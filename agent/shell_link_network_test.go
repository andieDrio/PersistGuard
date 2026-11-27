package main

import (
	"encoding/binary"
	"testing"
)

// Pure byte fixtures. No network path is passed to any filesystem or Shell API.
func shellLinkNetworkFixture(unicode, device bool) []byte {
	share, suffix := `\\files.example.invalid\share`, `Tools\agent.exe`
	headerSize := 28
	networkHeader := 20
	if unicode {
		share, suffix = `\\files.example.invalid\café`, `Tools\工具.exe`
		headerSize, networkHeader = 36, 28
	}
	network := make([]byte, networkHeader)
	binary.LittleEndian.PutUint32(network[8:], uint32(len(network)))
	network = append(network, []byte(`\\files.example.invalid\share`)...)
	network = append(network, 0)
	if device {
		binary.LittleEndian.PutUint32(network[4:], 1)
		binary.LittleEndian.PutUint32(network[12:], uint32(len(network)))
		network = append(network, 'Z', ':', 0)
	}
	if unicode {
		binary.LittleEndian.PutUint32(network[20:], uint32(len(network)))
		network = append(network, shortcutUTF16(share, true)...)
		if device {
			binary.LittleEndian.PutUint32(network[24:], uint32(len(network)))
			network = append(network, shortcutUTF16("Z:", true)...)
		}
	}
	binary.LittleEndian.PutUint32(network, uint32(len(network)))
	info := make([]byte, headerSize)
	binary.LittleEndian.PutUint32(info[4:], uint32(headerSize))
	binary.LittleEndian.PutUint32(info[8:], 2)
	binary.LittleEndian.PutUint32(info[20:], uint32(len(info)))
	info = append(info, network...)
	binary.LittleEndian.PutUint32(info[24:], uint32(len(info)))
	info = append(info, []byte(`Tools\agent.exe`)...)
	info = append(info, 0)
	if unicode {
		binary.LittleEndian.PutUint32(info[32:], uint32(len(info)))
		info = append(info, shortcutUTF16(suffix, true)...)
	}
	binary.LittleEndian.PutUint32(info, uint32(len(info)))
	header := make([]byte, 76)
	binary.LittleEndian.PutUint32(header, 76)
	copy(header[4:], shellLinkCLSID)
	binary.LittleEndian.PutUint32(header[20:], 2|32|128)
	data := append(header, info...)
	argument := shortcutUTF16("-enc FIXTURE", false)
	data = binary.LittleEndian.AppendUint16(data, uint16(len(argument)/2))
	data = append(data, argument...)
	return append(data, 0, 0, 0, 0)
}

func TestShellLinkNetworkFieldsRemainStoredAndUnresolved(t *testing.T) {
	for _, unicode := range []bool{false, true} {
		for _, device := range []bool{false, true} {
			data := shellLinkNetworkFixture(unicode, device)
			share, suffix := `\\files.example.invalid\share`, `Tools\agent.exe`
			mapped := ""
			if unicode {
				share, suffix = `\\files.example.invalid\café`, `Tools\工具.exe`
				// Unicode is authoritative even if the ANSI code page is unknown.
				data[76+36+28] = 0xe9
			}
			if device {
				mapped = "Z:"
			}
			got := parseShellLink(data)
			if got.Status != "unsupported" || got.Error != "unresolved_network_target" || got.TargetPath != "" ||
				got.NetworkShare != share || got.NetworkDevice != mapped || got.NetworkPathSuffix != suffix || got.Arguments != "-enc FIXTURE" {
				t.Fatalf("network fields lost or converted to a command: %+v", got)
			}
			for size := 0; size < len(data); size++ {
				if got := parseShellLink(data[:size]); got.Status == "parsed" {
					t.Fatalf("truncated network link produced a command at %d", size)
				}
			}
		}
	}
}

func TestShellLinkMixedLocalAndNetworkInfoCannotBecomeACommand(t *testing.T) {
	local := shellLinkFixture(`C:\Fixture\powershell.exe`, "--stored", "")
	oldSize := int(binary.LittleEndian.Uint32(local[76:]))
	info := append([]byte{}, local[76:76+oldSize]...)
	remote := shellLinkNetworkFixture(true, true)
	network := remote[76+36:]
	network = network[:binary.LittleEndian.Uint32(network)]
	binary.LittleEndian.PutUint32(info[8:], 3)
	binary.LittleEndian.PutUint32(info[20:], uint32(len(info)))
	info = append(info, network...)
	binary.LittleEndian.PutUint32(info, uint32(len(info)))
	data := append(append(append([]byte{}, local[:76]...), info...), local[76+oldSize:]...)
	got := parseShellLink(data)
	if got.Status != "unsupported" || got.Error != "unresolved_network_target" || got.TargetPath != `C:\Fixture\powershell.exe` || got.NetworkShare == "" {
		t.Fatalf("mixed target supplied command evidence: %+v", got)
	}
	data = withEnvironmentFixture(data, environmentBlockFixture(`%TEMP%\agent.exe`, true))
	if got := parseShellLink(data); got.Status != "unsupported" || got.NetworkShare == "" || got.EnvironmentTarget == "" {
		t.Fatalf("mixed environment/network evidence was lost: %+v", got)
	}
}

func TestShellLinkMalformedNetworkOffsetsAndStringsAreRejected(t *testing.T) {
	data := shellLinkNetworkFixture(true, true)
	networkStart := 76 + 36
	for _, offset := range []int{76 + 20, networkStart, networkStart + 8, networkStart + 12, networkStart + 20, networkStart + 24, 76 + 32} {
		broken := append([]byte{}, data...)
		binary.LittleEndian.PutUint32(broken[offset:], 0xffffffff)
		if got := parseShellLink(broken); got.Status != "error" {
			t.Fatalf("invalid network offset/extent at %d accepted: %+v", offset, got)
		}
	}
	for _, flags := range []uint32{0, 4} {
		broken := append([]byte{}, data...)
		binary.LittleEndian.PutUint32(broken[networkStart+4:], flags)
		if got := parseShellLink(broken); got.Status != "error" {
			t.Fatalf("invalid flags accepted: %+v", got)
		}
	}
	broken := append([]byte{}, data...)
	unicodeOffset := int(binary.LittleEndian.Uint32(broken[networkStart+20:]))
	binary.LittleEndian.PutUint16(broken[networkStart+unicodeOffset:], 0xd800)
	if got := parseShellLink(broken); got.Status != "error" {
		t.Fatalf("invalid Unicode accepted: %+v", got)
	}
	broken = append([]byte{}, data...)
	networkSize := int(binary.LittleEndian.Uint32(broken[networkStart:]))
	for i := unicodeOffset; i+1 < networkSize; i += 2 {
		binary.LittleEndian.PutUint16(broken[networkStart+i:], 'x')
	}
	if got := parseShellLink(broken); got.Status != "error" {
		t.Fatalf("unterminated Unicode accepted: %+v", got)
	}
	ansi := shellLinkNetworkFixture(false, false)
	ansi[76+28+20] = 0xe9
	if got := parseShellLink(ansi); got.Status != "unsupported" || got.Error != "unsupported_shortcut_encoding" {
		t.Fatalf("ANSI network code page was guessed: %+v", got)
	}
}
