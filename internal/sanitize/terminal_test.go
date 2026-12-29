/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/
package sanitize

import "testing"

func TestTerminal(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "plain text and unicode preserved",
			in:   "zlib-1.3.1 📦 ✓",
			want: "zlib-1.3.1 📦 ✓",
		},
		{
			name: "empty string",
			in:   "",
			want: "",
		},
		{
			name: "CSI SGR colors and truecolor",
			in:   "\x1b[31mred\x1b[0m \x1b[38;2;255;0;0mrgb\x1b[m",
			want: "red rgb",
		},
		{
			name: "CSI private mode and cursor controls",
			in:   "a\x1b[?25lb\x1b[2Jc\x1b[10;20Hd",
			want: "abcd",
		},
		{
			name: "CSI intermediate bytes",
			in:   "ok\x1b[0 qend",
			want: "okend",
		},
		{
			name: "unterminated CSI",
			in:   "pkg\x1b[31;1",
			want: "pkg",
		},
		{
			name: "8-bit CSI UTF-8",
			in:   "a\u009b31mb\u009b0mc",
			want: "abc",
		},
		{
			name: "8-bit CSI raw byte",
			in:   "a\x9b31mb",
			want: "ab",
		},
		{
			name: "OSC terminated by BEL",
			in:   "pkg\x1b]0;spoofed title\x07name",
			want: "pkgname",
		},
		{
			name: "OSC terminated by 7-bit ST",
			in:   "pkg\x1b]52;c;ZXZpbA==\x1b\\name",
			want: "pkgname",
		},
		{
			name: "OSC terminated by 8-bit ST",
			in:   "pkg\x1b]0;title\u009cname",
			want: "pkgname",
		},
		{
			name: "OSC containing multibyte rune with 0x9c continuation byte does not terminate early",
			in:   "pkg\x1b]0;✓still-osc\x07ok",
			want: "pkgok",
		},
		{
			name: "unterminated OSC dropped to EOF",
			in:   "pkg\x1b]0;spoofed-title",
			want: "pkg",
		},
		{
			name: "DCS sequence stripped",
			in:   "a\x1bP1$q\x1b\\b",
			want: "ab",
		},
		{
			name: "APC sequence stripped",
			in:   "a\x1b_Ga=T;data\x1b\\b",
			want: "ab",
		},
		{
			name: "PM sequence stripped",
			in:   "a\x1b^private\x1b\\b",
			want: "ab",
		},
		{
			name: "SOS sequence stripped",
			in:   "a\x1bXsos-msg\x1b\\b",
			want: "ab",
		},
		{
			name: "8-bit DCS/SOS/OSC/PM/APC sequences stripped",
			in:   "a\u0090dcs\u009cb\u0098sos\u009cc\u009dosc\u009cd\u009epm\u009ce\u009fapc\u009cf",
			want: "abcdef",
		},
		{
			name: "ISO-2022 charset designators stripped",
			in:   "a\x1b(Bb\x1b)0c",
			want: "abc",
		},
		{
			name: "C0 controls including CRLF, tab, NUL, DEL stripped",
			in:   "line1\r\nline2\t\x00\x07\x08\x1f\x7fend",
			want: "line1line2end",
		},
		{
			name: "C1 controls stripped",
			in:   "a\u0080b\u0085c\u009fd",
			want: "abc", // \u009f opens APC consuming trailing "d"
		},
		{
			name: "standalone C1 non-string controls stripped",
			in:   "a\u0080b\u0085c\u008fd",
			want: "abcd",
		},
		{
			name: "zero-width, BOM, and bidi override/isolate chars stripped",
			in:   "a\u200bb\u200cc\u200dd\u200ee\u200ff\u202ag\u202bh\u202ci\u202dj\u202ek\u2066l\u2067m\u2068n\u2069o\ufeffp",
			want: "abcdefghijklmnop",
		},
		{
			name: "combined attack payload",
			in:   "\x1b]52;c;ZXZpbA==\x07\x1b[2J\u202eevil\r\nfake\u009b31m!",
			want: "evilfake!",
		},
		{
			name: "trailing lone ESC",
			in:   "safe\x1b",
			want: "safe",
		},
		{
			name: "valid literal replacement rune preserved",
			in:   "a\ufffdb",
			want: "a\ufffdb",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Terminal(tc.in)
			if got != tc.want {
				t.Errorf("Terminal(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
