package main

import (
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

func shortcutUTF16(value string, terminated bool) []byte {
	units := utf16.Encode([]rune(value))
	if terminated {
		units = append(units, 0)
	}
	data := make([]byte, len(units)*2)
	for index, unit := range units {
		binary.LittleEndian.PutUint16(data[index*2:], unit)
	}
	return data
}

// Synthetic Shell Link data is written only to regular temporary test folders.
func shellLinkFixture(target, arguments, workingDirectory string) []byte {
	header := make([]byte, 76)
	binary.LittleEndian.PutUint32(header, 76)
	copy(header[4:], shellLinkCLSID)
	binary.LittleEndian.PutUint32(header[20:], 2|16|32|128)
	info := make([]byte, 36)
	binary.LittleEndian.PutUint32(info[4:], 36)
	binary.LittleEndian.PutUint32(info[8:], 1)
	binary.LittleEndian.PutUint32(info[12:], uint32(len(info)))
	volume := make([]byte, 20)
	binary.LittleEndian.PutUint32(volume, 20)
	binary.LittleEndian.PutUint32(volume[4:], 3)
	binary.LittleEndian.PutUint32(volume[12:], 16)
	info = append(info, volume...)
	binary.LittleEndian.PutUint32(info[16:], uint32(len(info)))
	ansi := strings.Map(func(r rune) rune {
		if r > 127 {
			return '?'
		}
		return r
	}, target)
	info = append(info, []byte(ansi)...)
	info = append(info, 0)
	binary.LittleEndian.PutUint32(info[24:], uint32(len(info)))
	info = append(info, 0)
	binary.LittleEndian.PutUint32(info[28:], uint32(len(info)))
	info = append(info, shortcutUTF16(target, true)...)
	binary.LittleEndian.PutUint32(info[32:], uint32(len(info)))
	info = append(info, 0, 0)
	binary.LittleEndian.PutUint32(info, uint32(len(info)))
	data := append(header, info...)
	for _, value := range []string{workingDirectory, arguments} {
		encoded := shortcutUTF16(value, false)
		data = binary.LittleEndian.AppendUint16(data, uint16(len(encoded)/2))
		data = append(data, encoded...)
	}
	return append(data, 0, 0, 0, 0)
}

func TestShellLinkPreservesStoredUnicodeFieldsWithoutResolution(t *testing.T) {
	target, arguments, working := `C:\Fixture café\powershell.exe`, `-enc FIXTURE --label "café"`, `C:\Fixture café`
	data := shellLinkFixture(target, arguments, working)
	result := parseShellLink(data)
	if result.Status != "parsed" || result.TargetPath != target || result.Arguments != arguments || result.WorkingDirectory != working || result.TargetSource != "link_info" {
		t.Fatalf("unexpected stored evidence: %+v", result)
	}
	for terminal := uint32(0); terminal < 4; terminal++ {
		binary.LittleEndian.PutUint32(data[len(data)-4:], terminal)
		if got := parseShellLink(data); got.Status != "parsed" {
			t.Fatalf("valid terminal block %d rejected: %+v", terminal, got)
		}
	}
	// A valid opaque IDList must be skipped, not interpreted or resolved.
	binary.LittleEndian.PutUint32(data[20:], binary.LittleEndian.Uint32(data[20:])|1)
	withIDList := append(append(append([]byte{}, data[:76]...), 2, 0, 0, 0), data[76:]...)
	if got := parseShellLink(withIDList); got.Status != "parsed" || got.TargetPath != target {
		t.Fatalf("IDList changed target: %+v", got)
	}
}

func TestShellLinkMalformedOffsetsAndTruncationsNeverProduceACommand(t *testing.T) {
	data := shellLinkFixture(`C:\Fixture\agent.exe`, "--example", `C:\Fixture`)
	for size := 0; size < len(data); size++ {
		if result := parseShellLink(data[:size]); result.Status == "parsed" {
			t.Fatalf("truncated file (%d bytes) was accepted", size)
		}
	}
	for _, offset := range []int{0, 76, 80, 88, 104, 108} {
		broken := append([]byte{}, data...)
		binary.LittleEndian.PutUint32(broken[offset:], 0xffffffff)
		if result := parseShellLink(broken); result.Status != "error" {
			t.Fatalf("invalid offset/size at %d was accepted: %+v", offset, result)
		}
	}
	broken := append([]byte{}, data...)
	broken[4] = 0
	if result := parseShellLink(broken); result.Status != "error" {
		t.Fatal("wrong CLSID was accepted")
	}
	baseOffset := int(binary.LittleEndian.Uint32(data[104:])) + 76
	broken = append([]byte{}, data...)
	binary.LittleEndian.PutUint16(broken[baseOffset:], 0xd800)
	if result := parseShellLink(broken); result.Status != "error" {
		t.Fatal("unpaired UTF-16 surrogate was accepted")
	}
	if result := parseShellLink(make([]byte, maxShortcutBytes+1)); result.Status != "error" {
		t.Fatal("oversized link was parsed")
	}
}

func TestShellLinkUnsupportedTargetsRemainStoredEvidence(t *testing.T) {
	for _, target := range []string{`\\example.invalid\share\agent.exe`, `%SystemRoot%\System32\cmd.exe`, `..\agent.exe`, `C:\Fixture\..\agent.exe`} {
		result := parseShellLink(shellLinkFixture(target, "--stored", `C:\Fixture`))
		if result.Status != "unsupported" || result.TargetPath != target || result.Arguments != "--stored" {
			t.Fatalf("target was guessed or discarded: %+v", result)
		}
	}
	for _, alternate := range []uint32{0x100, 0x200, 0x1000, 0x2000000, 0x80000000} {
		data := shellLinkFixture(`C:\Fixture\agent.exe`, "--stored", "")
		binary.LittleEndian.PutUint32(data[20:], binary.LittleEndian.Uint32(data[20:])|alternate)
		if result := parseShellLink(data); result.Status != "unsupported" {
			t.Fatalf("alternate target semantics were treated as resolved: %+v", result)
		}
	}
	remote := shellLinkFixture(`H:\MappedShare\agent.exe`, "--stored", "")
	binary.LittleEndian.PutUint32(remote[76+36+4:], 4)
	if result := parseShellLink(remote); result.Status != "unsupported" {
		t.Fatalf("remote volume was treated as a local target: %+v", result)
	}
	// Relative-path-only StringData is evidence, not a resolved executable.
	data := make([]byte, 76)
	binary.LittleEndian.PutUint32(data, 76)
	copy(data[4:], shellLinkCLSID)
	binary.LittleEndian.PutUint32(data[20:], 8|128)
	value := shortcutUTF16(`..\agent.exe`, false)
	data = binary.LittleEndian.AppendUint16(data, uint16(len(value)/2))
	data = append(data, value...)
	data = append(data, 0, 0, 0, 0)
	if result := parseShellLink(data); result.Status != "unsupported" || result.TargetPath != "" || result.RelativePath != `..\agent.exe` {
		t.Fatalf("relative path was resolved: %+v", result)
	}
}

func TestShellLinkASCIIProfileDoesNotGuessANSICodePages(t *testing.T) {
	header := make([]byte, 76)
	binary.LittleEndian.PutUint32(header, 76)
	copy(header[4:], shellLinkCLSID)
	binary.LittleEndian.PutUint32(header[20:], 2|32)
	info := make([]byte, 28)
	binary.LittleEndian.PutUint32(info[4:], 28)
	binary.LittleEndian.PutUint32(info[8:], 1)
	binary.LittleEndian.PutUint32(info[12:], 28)
	volume := make([]byte, 20)
	binary.LittleEndian.PutUint32(volume, 20)
	binary.LittleEndian.PutUint32(volume[12:], 16)
	info = append(info, volume...)
	binary.LittleEndian.PutUint32(info[16:], uint32(len(info)))
	info = append(info, []byte("C:\\Fixture\\agent.exe\x00")...)
	binary.LittleEndian.PutUint32(info[24:], uint32(len(info)))
	info = append(info, 0)
	binary.LittleEndian.PutUint32(info, uint32(len(info)))
	data := append(header, info...)
	data = binary.LittleEndian.AppendUint16(data, 9)
	data = append(data, []byte("--fixture")...)
	data = append(data, 0, 0, 0, 0)
	if got := parseShellLink(data); got.Status != "parsed" || got.Arguments != "--fixture" {
		t.Fatalf("ASCII ANSI profile failed: %+v", got)
	}
	data[76+48+4] = 0xe9
	if got := parseShellLink(data); got.Status != "unsupported" || got.Error != "unsupported_shortcut_encoding" {
		t.Fatalf("ANSI code page was guessed: %+v", got)
	}
}

func environmentBlockFixture(value string, unicode bool) []byte {
	block := make([]byte, 0x314)
	binary.LittleEndian.PutUint32(block, uint32(len(block)))
	binary.LittleEndian.PutUint32(block[4:], 0xa0000001)
	if unicode {
		copy(block[268:], shortcutUTF16(value, true))
	} else {
		copy(block[8:], value)
	}
	return block
}

func withEnvironmentFixture(data, block []byte) []byte {
	result := append([]byte{}, data[:len(data)-4]...)
	binary.LittleEndian.PutUint32(result[20:], binary.LittleEndian.Uint32(result[20:])|0x200)
	result = append(result, block...)
	return append(result, 0, 0, 0, 0)
}

func TestShellLinkEnvironmentTargetsStayUnresolved(t *testing.T) {
	for _, unicode := range []bool{false, true} {
		value := `%SystemRoot%\System32\cmd.exe`
		if unicode {
			value = `%USERPROFILE%\café\agent.exe`
		}
		block := environmentBlockFixture(value, unicode)
		if unicode {
			// Unicode takes precedence over a conflicting, unknown ANSI code page.
			block[8] = 0xe9
		}
		data := withEnvironmentFixture(shellLinkFixture(`C:\Fixture\cmd.exe`, "--stored", ""), block)
		for _, flags := range []uint32{0x200, 0x200 | 0x2000000, 0} {
			binary.LittleEndian.PutUint32(data[20:], 2|16|32|128|flags)
			got := parseShellLink(data)
			if got.Status != "unsupported" || got.Error != "unresolved_environment_target" || got.EnvironmentTarget != value || got.TargetPath != `C:\Fixture\cmd.exe` || got.Arguments != "--stored" {
				t.Fatalf("environment evidence was expanded, discarded, or assessed: %+v", got)
			}
		}
		// Environment-only shortcuts need no LinkInfo or target access.
		header := append([]byte{}, data[:76]...)
		binary.LittleEndian.PutUint32(header[20:], 0x200)
		onlyEnvironment := append(append(header, block...), 0, 0, 0, 0)
		if got := parseShellLink(onlyEnvironment); got.EnvironmentTarget != value || got.Status != "unsupported" || got.TargetPath != "" {
			t.Fatalf("environment-only evidence was lost: %+v", got)
		}
	}
}

func TestShellLinkMalformedEnvironmentBlocksNeverSupplyCommands(t *testing.T) {
	base := shellLinkFixture(`C:\Fixture\agent.exe`, "--stored", "")
	valid := environmentBlockFixture(`%TEMP%\agent.exe`, true)
	for _, kind := range []string{"short", "duplicate", "unterminated_unicode", "unterminated_ansi", "unterminated_ansi_with_unicode", "surrogate", "empty"} {
		block := append([]byte{}, valid...)
		switch kind {
		case "short":
			block = block[:len(block)-1]
			binary.LittleEndian.PutUint32(block, uint32(len(block)))
		case "duplicate":
			block = append(block, valid...)
		case "unterminated_unicode":
			for i := 268; i < len(block); i += 2 {
				binary.LittleEndian.PutUint16(block[i:], 'x')
			}
		case "unterminated_ansi":
			clear(block[268:])
			for i := 8; i < 268; i++ {
				block[i] = 'x'
			}
		case "unterminated_ansi_with_unicode":
			for i := 8; i < 268; i++ {
				block[i] = 'x'
			}
		case "surrogate":
			binary.LittleEndian.PutUint16(block[268:], 0xd800)
		case "empty":
			clear(block[8:])
		}
		if got := parseShellLink(withEnvironmentFixture(base, block)); got.Status != "error" || got.Error != "invalid_shortcut" {
			t.Fatalf("%s environment block accepted: %+v", kind, got)
		}
	}
	ansi := environmentBlockFixture("caf\xe9", false)
	if got := parseShellLink(withEnvironmentFixture(base, ansi)); got.Status != "unsupported" || got.Error != "unsupported_shortcut_encoding" {
		t.Fatalf("ANSI environment encoding was guessed: %+v", got)
	}
}

func FuzzParseShellLink(f *testing.F) {
	f.Add(shellLinkNetworkFixture(true, true))
	f.Add(shellLinkNetworkFixture(false, false))
	f.Add(withEnvironmentFixture(shellLinkFixture(`C:\Fixture\agent.exe`, "--stored", ""), environmentBlockFixture(`%TEMP%\agent.exe`, true)))
	f.Add(shellLinkFixture(`C:\Fixture\agent.exe`, "--stored", ""))
	f.Add([]byte("not a shortcut"))
	f.Fuzz(func(t *testing.T, data []byte) {
		result := parseShellLink(data)
		if result.Status == "parsed" && (!localShortcutTarget(result.TargetPath) || result.Error != "") {
			t.Fatal("parser emitted an ineligible target")
		}
	})
}
