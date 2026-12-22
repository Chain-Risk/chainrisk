/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package sanitize

import (
	"strings"
	"unicode/utf8"
)

// Terminal strips ANSI/ECMA-48 escape sequences (7-bit and 8-bit CSI, OSC, DCS,
// APC, PM, SOS, and ISO-2022 intermediate escapes), C0/C1 control characters
// (including \r and \n), invalid raw bytes, zero-width characters, BOM, and
// Unicode bidirectional override/isolate characters so untrusted strings are
// safe to print on a single line in terminals and CI logs.
func Terminal(s string) string {
	var b strings.Builder
	b.Grow(len(s))

	for i := 0; i < len(s); {
		if s[i] == 0x1b { // ESC
			if i+1 >= len(s) {
				break
			}
			switch next := s[i+1]; next {
			case '[': // 7-bit CSI: ESC [ [0-?]* [ -/]* [@-~]
				i = skipCSI(s, i+2)
				continue
			case ']', 'P', 'X', '^', '_': // OSC, DCS, SOS, PM, APC
				i = skipStringSeq(s, i+2)
				continue
			default:
				// ISO-2022 / Fe intermediate escape sequences (e.g. ESC ( B)
				if next >= 0x20 && next <= 0x2f {
					j := i + 2
					for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
						j++
					}
					if j < len(s) && s[j] >= 0x30 && s[j] <= 0x7e {
						j++
					}
					i = j
					continue
				}
				// Drop lone ESC; keep scanning remaining bytes normally.
				i++
				continue
			}
		}

		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			// Guard against raw non-UTF-8 C1 bytes (e.g. 0x9B CSI).
			raw := s[i]
			if raw == 0x9b {
				i = skipCSI(s, i+1)
				continue
			}
			if isC1StringIntroducer(rune(raw)) {
				i = skipStringSeq(s, i+1)
				continue
			}
			i++
			continue
		}

		if r == 0x009b { // 8-bit CSI
			i = skipCSI(s, i+size)
			continue
		}
		if isC1StringIntroducer(r) { // 8-bit DCS/SOS/OSC/PM/APC
			i = skipStringSeq(s, i+size)
			continue
		}

		if isStrippedRune(r) {
			i += size
			continue
		}

		b.WriteRune(r)
		i += size
	}

	return b.String()
}

// skipCSI consumes parameter bytes (0x30-0x3F), intermediate bytes (0x20-0x2F),
// and the optional final byte (0x40-0x7E).
func skipCSI(s string, i int) int {
	for i < len(s) && s[i] >= 0x30 && s[i] <= 0x3f {
		i++
	}
	for i < len(s) && s[i] >= 0x20 && s[i] <= 0x2f {
		i++
	}
	if i < len(s) && s[i] >= 0x40 && s[i] <= 0x7e {
		i++
	}
	return i
}

// skipStringSeq consumes an OSC, DCS, SOS, PM, or APC payload up to and
// including its terminator (BEL 0x07, 7-bit ST ESC \, or 8-bit ST U+009C/0x9C).
// Unterminated payloads are dropped through the end of the string.
func skipStringSeq(s string, i int) int {
	for i < len(s) {
		if s[i] == 0x07 { // BEL
			return i + 1
		}
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' { // 7-bit ST
			return i + 2
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == 0x009c { // UTF-8 8-bit ST
			return i + size
		}
		if r == utf8.RuneError && size == 1 && s[i] == 0x9c { // raw 8-bit ST
			return i + 1
		}
		i += size
	}
	return i
}

func isC1StringIntroducer(r rune) bool {
	switch r {
	case 0x0090, // DCS
		0x0098, // SOS
		0x009d, // OSC
		0x009e, // PM
		0x009f: // APC
		return true
	default:
		return false
	}
}

func isStrippedRune(r rune) bool {
	switch {
	case r <= 0x1f || r == 0x7f: // C0 controls (includes \r, \n, \t, NUL, DEL)
		return true
	case r >= 0x80 && r <= 0x9f: // C1 controls
		return true
	case r >= 0x200b && r <= 0x200f: // Zero-width & LRM/RLM marks
		return true
	case r >= 0x202a && r <= 0x202e: // Bidi embedding/override chars
		return true
	case r >= 0x2066 && r <= 0x2069: // Bidi isolate chars
		return true
	case r == 0xfeff: // BOM / ZWNBSP
		return true
	default:
		return false
	}
}
