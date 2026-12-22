/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/
package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsColorDisabledWithEnv(t *testing.T) {
	tests := []struct {
		name string
		flag bool
		set  bool
		val  string
		want bool
	}{
		{name: "unset and no flag", flag: false, set: false, val: "", want: false},
		{name: "empty env and no flag", flag: false, set: true, val: "", want: false},
		{name: "NO_COLOR=1", flag: false, set: true, val: "1", want: true},
		{name: "NO_COLOR=0 still disables per spec", flag: false, set: true, val: "0", want: true},
		{name: "flag true overrides unset env", flag: true, set: false, val: "", want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lookup := func(key string) (string, bool) {
				if key != "NO_COLOR" {
					return "", false
				}
				return tc.val, tc.set
			}
			if got := IsColorDisabledWithEnv(tc.flag, lookup); got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRunSBOMInfoSanitizesOutputAndErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evil.json")
	content := `{
  "packages": [
    { "SPDXID": "SPDXRef-a", "name": "pkg\u001b[31m-a\r\nforged" },
    { "SPDXID": "SPDXRef-b", "name": "pkg\u001b]0;title\u0007\u202e-b" }
  ],
  "relationships": [
    { "spdxElementId": "SPDXRef-a", "relatedSpdxElement": "SPDXRef-b", "relationshipType": "DEPENDS_ON" }
  ]
}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp sbom: %v", err)
	}

	var stdout, stderr bytes.Buffer
	err := RunSBOMInfo(path, strings.NewReader(""), &stdout, &stderr, Options{NoColor: true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stderr.String(), "no PURL") {
		t.Errorf("expected no-PURL completeness warning on stderr, got %q", stderr.String())
	}
	out := stdout.String()
	for _, forbidden := range []string{"\x1b", "\x07", "\r", "\u202e"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("stdout contains unsanitized control sequence %q: %q", forbidden, out)
		}
	}
	if !strings.Contains(out, "pkg-aforged (SPDXRef-a) → pkg-b (SPDXRef-b)") {
		t.Errorf("expected sanitized edge in stdout, got %q", out)
	}
}

func TestRunBlastSanitizesTargetAndNodes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evil.json")
	content := `{
  "packages": [
    { "SPDXID": "SPDXRef-a", "name": "core\u009b31m" },
    { "SPDXID": "SPDXRef-b", "name": "app\u2066evil\u2069" }
  ],
  "relationships": [
    { "spdxElementId": "SPDXRef-b", "relatedSpdxElement": "SPDXRef-a", "relationshipType": "DEPENDS_ON" }
  ]
}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp sbom: %v", err)
	}

	var stdout, stderr bytes.Buffer
	err := RunBlast(path, "SPDXRef-a", strings.NewReader(""), &stdout, &stderr, Options{NoColor: true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := stdout.String()
	for _, forbidden := range []string{"\x1b", "\u009b", "\r", "\u2066", "\u2069"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("stdout contains unsanitized sequence %q: %q", forbidden, out)
		}
	}
	if !strings.Contains(out, "Target: core (SPDXRef-a)") {
		t.Errorf("expected sanitized target in stdout, got %q", out)
	}
	if !strings.Contains(out, "Total Downstream Impact: 1") {
		t.Errorf("expected downstream impact 1 in stdout, got %q", out)
	}
}

func TestRunStdinAndSanitizedFileError(t *testing.T) {
	valid := `{"packages":[{"SPDXID":"SPDXRef-a","name":"a"},{"SPDXID":"SPDXRef-b","name":"b"}],"relationships":[{"spdxElementId":"SPDXRef-b","relatedSpdxElement":"SPDXRef-a","relationshipType":"DEPENDS_ON"}]}`
	var stdout, stderr bytes.Buffer
	if err := RunSBOMInfo("-", strings.NewReader(valid), &stdout, &stderr, Options{}); err != nil {
		t.Fatalf("expected stdin '-' to parse cleanly, got %v", err)
	}
	stdout.Reset()
	if err := RunBlast("-", "a", strings.NewReader(valid), &stdout, &stderr, Options{}); err != nil {
		t.Fatalf("expected blast stdin '-' to parse cleanly, got %v", err)
	}

	// Oversized stdin returns wrapped ErrLimitExceeded.
	if err := RunSBOMInfo("-", strings.NewReader(valid), &stdout, &stderr, Options{MaxFileBytes: 10}); err == nil || !strings.Contains(err.Error(), "limit exceeded") {
		t.Fatalf("expected limit exceeded error for oversized stdin, got %v", err)
	}

	badPath := "missing\x1b[31m\r\nfile.json"
	err := RunSBOMInfo(badPath, strings.NewReader(""), &stdout, &stderr, Options{})
	if err == nil {
		t.Fatal("expected parse error for missing file")
	}
	if strings.Contains(err.Error(), "\x1b") || strings.Contains(err.Error(), "\r") || strings.Contains(err.Error(), "\n") {
		t.Errorf("error message was not sanitized: %q", err.Error())
	}
}

func TestWriteHeaderAndSectionSanitize(t *testing.T) {
	var buf bytes.Buffer
	WriteHeader(&buf, "T\x1b[31mITLE\r\n", "\u202e!", Options{NoColor: true})
	WriteSection(&buf, "SEC\u009b0m", "", Options{NoColor: false})
	out := buf.String()
	for _, forbidden := range []string{"\x1b", "\u009b", "\r", "\u202e"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("header/section contains unsanitized %q: %q", forbidden, out)
		}
	}
}
