package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"unicode/utf16"
)

// This parser reads stored fields only. It never invokes the Shell, resolves
// IDLists/relative paths, expands environment variables, or opens the target.
// Format: https://learn.microsoft.com/openspecs/windows_protocols/ms-shllink/
const maxShortcutBytes = 1024 * 1024

type shortcutEvidence struct {
	Status            string `json:"status"`
	TargetPath        string `json:"target_path,omitempty"`
	TargetSource      string `json:"target_source,omitempty"`
	Arguments         string `json:"arguments,omitempty"`
	WorkingDirectory  string `json:"working_directory,omitempty"`
	RelativePath      string `json:"relative_path,omitempty"`
	EnvironmentTarget string `json:"environment_target,omitempty"`
	NetworkShare      string `json:"network_share,omitempty"`
	NetworkDevice     string `json:"network_device,omitempty"`
	NetworkPathSuffix string `json:"network_path_suffix,omitempty"`
	Error             string `json:"error,omitempty"`
}

var shellLinkCLSID = []byte{1, 0x14, 2, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46}
var errShortcutFormat = errors.New("invalid_shortcut")
var errShortcutEncoding = errors.New("unsupported_shortcut_encoding")

func shortcutText(data []byte, unicode bool) (string, error) {
	if !unicode {
		// ANSI code pages vary between endpoints. ASCII is unambiguous; do not
		// guess a code page for other bytes when Unicode data is unavailable.
		for _, value := range data {
			if value == 0 {
				return "", errShortcutFormat
			}
			if value > 127 {
				return "", errShortcutEncoding
			}
		}
		return string(data), nil
	}
	if len(data)%2 != 0 {
		return "", errShortcutFormat
	}
	units := make([]uint16, len(data)/2)
	for index := range units {
		units[index] = binary.LittleEndian.Uint16(data[index*2:])
	}
	for index := 0; index < len(units); index++ {
		value := units[index]
		if value == 0 {
			return "", errShortcutFormat
		}
		if value >= 0xd800 && value <= 0xdbff {
			if index+1 >= len(units) || units[index+1] < 0xdc00 || units[index+1] > 0xdfff {
				return "", errShortcutFormat
			}
			index++
		} else if value >= 0xdc00 && value <= 0xdfff {
			return "", errShortcutFormat
		}
	}
	return string(utf16.Decode(units)), nil
}

func shortcutTerminatedString(data []byte, offset, header uint32, unicode bool) (string, error) {
	if offset < header || uint64(offset) >= uint64(len(data)) {
		return "", errShortcutFormat
	}
	start := int(offset)
	step := 1
	if unicode {
		step = 2
	}
	for end := start; end+step <= len(data) && end-start <= 65534; end += step {
		if data[end] == 0 && (!unicode || data[end+1] == 0) {
			return shortcutText(data[start:end], unicode)
		}
	}
	return "", errShortcutFormat
}

func localShortcutTarget(path string) bool {
	if len(path) < 4 || path[1:3] != `:\` || !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", rune(path[0])) ||
		strings.ContainsAny(path[3:], ":<>|\"*?%\x00\r\n") {
		return false
	}
	for _, part := range strings.Split(path[3:], `\`) {
		if part == "" || part == "." || part == ".." || strings.TrimRight(part, ". ") != part || strings.ContainsFunc(part, func(r rune) bool { return r < ' ' }) {
			return false
		}
	}
	return true
}

func shortcutLinkInfo(data []byte, result *shortcutEvidence) (string, error) {
	if len(data) < 28 {
		return "", errShortcutFormat
	}
	header := binary.LittleEndian.Uint32(data[4:])
	flags := binary.LittleEndian.Uint32(data[8:])
	if (header != 28 && header < 36) || uint64(header) > uint64(len(data)) || flags&^uint32(3) != 0 {
		return "", errShortcutFormat
	}
	if flags&2 != 0 {
		offset := binary.LittleEndian.Uint32(data[20:])
		if offset < header || uint64(offset)+20 > uint64(len(data)) {
			return "", errShortcutFormat
		}
		size := binary.LittleEndian.Uint32(data[offset:])
		if size < 20 || uint64(offset)+uint64(size) > uint64(len(data)) {
			return "", errShortcutFormat
		}
		share, device, err := shortcutNetworkInfo(data[offset : uint64(offset)+uint64(size)])
		if err != nil {
			return "", err
		}
		suffixOffset := binary.LittleEndian.Uint32(data[24:])
		if header >= 36 {
			suffixOffset = binary.LittleEndian.Uint32(data[32:])
		}
		suffix, err := shortcutTerminatedString(data, suffixOffset, header, header >= 36)
		if err != nil {
			return "", err
		}
		if len(suffix) > 32767 {
			return "", errShortcutFormat
		}
		result.NetworkShare, result.NetworkDevice, result.NetworkPathSuffix = share, device, suffix
	}
	if flags&1 == 0 {
		return "", nil
	}
	volume := binary.LittleEndian.Uint32(data[12:])
	if volume < header || uint64(volume)+16 > uint64(len(data)) {
		return "", errShortcutFormat
	}
	volumeSize := binary.LittleEndian.Uint32(data[volume:])
	if volumeSize < 16 || uint64(volume)+uint64(volumeSize) > uint64(len(data)) {
		return "", errShortcutFormat
	}
	if binary.LittleEndian.Uint32(data[volume+4:]) == 4 {
		return "", nil
	} // Stored remote-drive target.
	baseOffset, suffixOffset := binary.LittleEndian.Uint32(data[16:]), binary.LittleEndian.Uint32(data[24:])
	unicode := header >= 36
	if unicode {
		baseOffset, suffixOffset = binary.LittleEndian.Uint32(data[28:]), binary.LittleEndian.Uint32(data[32:])
	}
	base, err := shortcutTerminatedString(data, baseOffset, header, unicode)
	if err != nil {
		return "", err
	}
	suffix, err := shortcutTerminatedString(data, suffixOffset, header, unicode)
	if err != nil {
		return "", err
	}
	if suffix != "" {
		base = strings.TrimRight(base, `\`) + `\` + strings.TrimLeft(suffix, `\`)
	}
	if len(base) > 32767 {
		return "", errShortcutFormat
	}
	return base, nil
}

func parseShellLink(data []byte) shortcutEvidence {
	failure := func(err error) shortcutEvidence {
		status := "error"
		if errors.Is(err, errShortcutEncoding) {
			status = "unsupported"
		}
		return shortcutEvidence{Status: status, Error: err.Error()}
	}
	if len(data) < 76 || len(data) > maxShortcutBytes || binary.LittleEndian.Uint32(data) != 76 || !bytes.Equal(data[4:20], shellLinkCLSID) {
		return failure(errShortcutFormat)
	}
	flags := binary.LittleEndian.Uint32(data[20:])
	position := 76
	if flags&1 != 0 {
		if len(data)-position < 2 {
			return failure(errShortcutFormat)
		}
		size := int(binary.LittleEndian.Uint16(data[position:]))
		position += 2
		if size < 2 || size > len(data)-position || data[position+size-1] != 0 || data[position+size-2] != 0 {
			return failure(errShortcutFormat)
		}
		position += size
	}
	result := shortcutEvidence{Status: "unsupported", Error: "unsupported_shortcut_target"}
	if flags&2 != 0 {
		if len(data)-position < 4 {
			return failure(errShortcutFormat)
		}
		size := uint64(binary.LittleEndian.Uint32(data[position:]))
		if size < 28 || size > uint64(len(data)-position) {
			return failure(errShortcutFormat)
		}
		target, err := shortcutLinkInfo(data[position:position+int(size)], &result)
		if err != nil {
			return failure(err)
		}
		result.TargetPath = target
		if target != "" {
			result.TargetSource = "link_info"
		}
		position += int(size)
	}
	for index, bit := range []uint32{4, 8, 16, 32, 64} {
		if flags&bit == 0 {
			continue
		}
		if len(data)-position < 2 {
			return failure(errShortcutFormat)
		}
		count := int(binary.LittleEndian.Uint16(data[position:]))
		position += 2
		if count > 32767 {
			return failure(errShortcutFormat)
		}
		length := count
		if flags&128 != 0 {
			length *= 2
		}
		if length > len(data)-position {
			return failure(errShortcutFormat)
		}
		value, err := shortcutText(data[position:position+length], flags&128 != 0)
		if err != nil {
			return failure(err)
		}
		position += length
		switch index {
		case 1:
			result.RelativePath = value
		case 2:
			result.WorkingDirectory = value
		case 3:
			result.Arguments = value
		}
	}
	// Read stored environment text; never expand it or use it as a command.
	hasEnvironment := false
	// Validate ExtraData extents without invoking any of its resolution mechanisms.
	terminal := false
	for len(data)-position >= 4 {
		size := uint64(binary.LittleEndian.Uint32(data[position:]))
		if size < 4 {
			position += 4
			terminal = true
			break
		}
		if size < 8 || size > uint64(len(data)-position) {
			return failure(errShortcutFormat)
		}
		if binary.LittleEndian.Uint32(data[position+4:]) == 0xa0000001 {
			// MS-SHLLINK 2.5.4: 8-byte header, 260 ANSI bytes, 520 Unicode bytes.
			if size != 0x314 || hasEnvironment {
				return failure(errShortcutFormat)
			}
			hasEnvironment = true
			block := data[position : position+int(size)]
			if bytes.IndexByte(block[8:268], 0) < 0 {
				return failure(errShortcutFormat)
			}
			text, unicode := block[268:788], true
			if text[0] == 0 && text[1] == 0 {
				text, unicode = block[8:268], false
			}
			value, err := shortcutTerminatedString(text, 0, 0, unicode)
			if err != nil {
				return failure(err)
			}
			if value == "" {
				return failure(errShortcutFormat)
			}
			result.EnvironmentTarget = value
		}
		position += int(size)
	}
	if !terminal || position != len(data) {
		return failure(errShortcutFormat)
	}
	// ForceNoLinkInfo, environment paths and advertised targets have alternate
	// resolution semantics. Preserve stored fields but do not assess them as targets.
	if result.NetworkShare != "" {
		result.Error = "unresolved_network_target"
	} else if hasEnvironment {
		result.Error = "unresolved_environment_target"
	} else if flags&(0x100|0x200|0x1000|0x2000000|0xf8000000) == 0 && localShortcutTarget(result.TargetPath) {
		result.Status, result.Error = "parsed", ""
	}
	return result
}
