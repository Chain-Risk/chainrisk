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
	"testing"
	"unicode/utf8"
)

func FuzzSanitizeTerminal(f *testing.F) {
	seeds := []string{
		"",
		"normal-pkg@1.0.0",
		"\x1b[31mred\x1b[0m",
		"\x1b]0;title\x07ok",
		"\x1b]52;c;abc\x1b\\ok",
		"\u009b31m\u009d0;t\u009cok",
		"\u202e\u200b\u2066\ufeff\r\n\x00\x7f",
		"\x9b31m\xff\xfe",
		"\x1bP1$q\x1b\\\x1b_apc\x1b\\\x1b^pm\x1b\\\x1bXsos\x1b\\",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, in string) {
		out := Terminal(in)
		if !utf8.ValidString(out) {
			t.Fatalf("Terminal produced invalid UTF-8: %q", out)
		}
		if strings.ContainsAny(out, "\x00\x07\x08\r\n\t\x1b\x7f") {
			t.Fatalf("Terminal leaked C0 control byte: %q", out)
		}
		// Must be idempotent.
		if again := Terminal(out); again != out {
			t.Fatalf("Terminal not idempotent: %q vs %q", out, again)
		}
		// Never expands output length.
		if len(out) > len(in) {
			t.Fatalf("Terminal expanded input (%d -> %d)", len(in), len(out))
		}
	})
}
