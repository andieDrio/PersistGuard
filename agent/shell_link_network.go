package main

import (
	"bytes"
	"encoding/binary"
)

// MS-SHLLINK 2.3.2. Decode stored fields only. No path, mapping, DNS, or share API
// is called; the prefix and suffix remain separate evidence, never a command.
func shortcutNetworkInfo(data []byte) (string, string, error) {
	if len(data) < 20 {
		return "", "", errShortcutFormat
	}
	flags := binary.LittleEndian.Uint32(data[4:])
	netOffset, deviceOffset := binary.LittleEndian.Uint32(data[8:]), binary.LittleEndian.Uint32(data[12:])
	if flags & ^uint32(3) != 0 || (flags&1 == 0 && deviceOffset != 0) {
		return "", "", errShortcutFormat
	}
	header := uint32(20)
	unicode := netOffset > 20
	if unicode {
		header = 24
		if flags&1 != 0 {
			header = 28
		}
	}
	if uint64(header) > uint64(len(data)) {
		return "", "", errShortcutFormat
	}
	// Validate ANSI extents even when Unicode is authoritative, without guessing
	// the endpoint's ANSI code page. Each string must terminate inside this block.
	terminated := func(offset uint32) bool {
		return offset >= header && uint64(offset) < uint64(len(data)) && bytes.IndexByte(data[offset:], 0) >= 0
	}
	if !terminated(netOffset) || (flags&1 != 0 && !terminated(deviceOffset)) {
		return "", "", errShortcutFormat
	}
	if unicode {
		netOffset = binary.LittleEndian.Uint32(data[20:])
		if flags&1 != 0 {
			deviceOffset = binary.LittleEndian.Uint32(data[24:])
		}
	}
	share, err := shortcutTerminatedString(data, netOffset, header, unicode)
	if err != nil {
		return "", "", err
	}
	device := ""
	if flags&1 != 0 {
		device, err = shortcutTerminatedString(data, deviceOffset, header, unicode)
		if err != nil {
			return "", "", err
		}
		if device == "" {
			return "", "", errShortcutFormat
		}
	}
	if share == "" || len(share) > 32767 || len(device) > 32767 {
		return "", "", errShortcutFormat
	}
	return share, device, nil
}
