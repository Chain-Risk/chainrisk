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
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLICommandsFormatsAndErrors(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.json")
	head := filepath.Join(dir, "head.json")
	baseJSON := `{
  "spdxVersion": "SPDX-2.3",
  "packages": [
    {"SPDXID": "a", "name": "a", "versionInfo": "1.0.0"},
    {"SPDXID": "b", "name": "b", "versionInfo": "1.0.0"},
    {"SPDXID": "old", "name": "old", "versionInfo": "1.0.0"}
  ],
  "relationships": [
    {"spdxElementId": "b", "relatedSpdxElement": "a", "relationshipType": "DEPENDS_ON"},
    {"spdxElementId": "doc", "relatedSpdxElement": "a", "relationshipType": "DESCRIBES"}
  ]
}`
	headJSON := `{
  "spdxVersion": "SPDX-2.3",
  "packages": [
    {"SPDXID": "a", "name": "a", "versionInfo": "1.0.0"},
    {"SPDXID": "b", "name": "b", "versionInfo": "1.0.0"},
    {"SPDXID": "c", "name": "c", "versionInfo": "1.0.0"},
    {"SPDXID": "added", "name": "added", "versionInfo": "1.0.0"}
  ],
  "relationships": [
    {"spdxElementId": "b", "relatedSpdxElement": "a", "relationshipType": "DEPENDS_ON"},
    {"spdxElementId": "c", "relatedSpdxElement": "b", "relationshipType": "DEPENDS_ON"},
    {"spdxElementId": "c", "relatedSpdxElement": "added", "relationshipType": "DEPENDS_ON"}
  ]
}`
	if err := os.WriteFile(base, []byte(baseJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(head, []byte(headJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	for _, f := range []string{"text", "json", "sarif", "mermaid"} {
		stdout.Reset()
		stderr.Reset()
		opts := Options{Format: f, ToolVersion: "test"}
		if err := RunSBOMInfo(base, strings.NewReader(""), &stdout, &stderr, opts); err != nil {
			t.Errorf("RunSBOMInfo(%s): %v", f, err)
		}
		stdout.Reset()
		opts.ShowPaths = true
		if err := RunBlast(head, "a", strings.NewReader(""), &stdout, &stderr, opts); err != nil {
			t.Errorf("RunBlast(%s): %v", f, err)
		}
		stdout.Reset()
		opts.Top = 2
		if err := RunChokepoints(head, strings.NewReader(""), &stdout, &stderr, opts); err != nil {
			t.Errorf("RunChokepoints(%s): %v", f, err)
		}
		stdout.Reset()
		if err := RunDiff(base, head, strings.NewReader(""), &stdout, &stderr, opts); err != nil {
			t.Errorf("RunDiff(%s): %v", f, err)
		}
	}

	// Output to file via safeout and stdout via "-".
	outPath := filepath.Join(dir, "out.json")
	stdout.Reset()
	if err := RunChokepoints(head, strings.NewReader(""), &stdout, &stderr, Options{Format: "json", Output: outPath}); err != nil {
		t.Fatalf("RunChokepoints file output: %v", err)
	}
	if _, err := os.Stat(outPath); err != nil {
		t.Fatalf("expected output file: %v", err)
	}
	stdout.Reset()
	if err := RunChokepoints(head, strings.NewReader(""), &stdout, &stderr, Options{Format: "json", Output: "-"}); err != nil {
		t.Fatalf("RunChokepoints '-' output: %v", err)
	}

	// Policy failures return ErrPolicyFailed.
	if err := RunBlast(head, "a", strings.NewReader(""), &stdout, &stderr, Options{HasFailOnImpact: true, FailOnImpact: 2}); !errors.Is(err, ErrPolicyFailed) {
		t.Errorf("expected ErrPolicyFailed on RunBlast, got %v", err)
	}
	if err := RunDiff(base, head, strings.NewReader(""), &stdout, &stderr, Options{HasFailOnNewHighImpact: true, FailOnNewHighImpact: 1}); !errors.Is(err, ErrPolicyFailed) {
		t.Errorf("expected ErrPolicyFailed on RunDiff, got %v", err)
	}

	// Validation & error branches.
	badFmt := Options{Format: "yaml"}
	badScope := Options{Scope: "nope"}
	if err := RunSBOMInfo(base, strings.NewReader(""), &stdout, &stderr, badFmt); err == nil {
		t.Error("expected format error")
	}
	if err := RunSBOMInfo(base, strings.NewReader(""), &stdout, &stderr, badScope); err == nil {
		t.Error("expected scope error")
	}
	if err := RunBlast(base, "a", strings.NewReader(""), &stdout, &stderr, badFmt); err == nil {
		t.Error("expected blast format error")
	}
	if err := RunBlast("missing.json", "a", strings.NewReader(""), &stdout, &stderr, Options{}); err == nil {
		t.Error("expected blast missing file error")
	}
	if err := RunBlast(base, "a", strings.NewReader(""), &stdout, &stderr, badScope); err == nil {
		t.Error("expected blast scope error")
	}
	if err := RunBlast(base, "nope", strings.NewReader(""), &stdout, &stderr, Options{}); err == nil {
		t.Error("expected blast unknown target error")
	}
	if err := RunChokepoints(base, strings.NewReader(""), &stdout, &stderr, badFmt); err == nil {
		t.Error("expected chokepoints format error")
	}
	if err := RunChokepoints("missing.json", strings.NewReader(""), &stdout, &stderr, Options{}); err == nil {
		t.Error("expected chokepoints missing file error")
	}
	if err := RunChokepoints(base, strings.NewReader(""), &stdout, &stderr, badScope); err == nil {
		t.Error("expected chokepoints scope error")
	}
	if err := RunDiff(base, head, strings.NewReader(""), &stdout, &stderr, badFmt); err == nil {
		t.Error("expected diff format error")
	}
	if err := RunDiff("missing.json", head, strings.NewReader(""), &stdout, &stderr, Options{}); err == nil {
		t.Error("expected diff missing base error")
	}
	if err := RunDiff(base, "missing.json", strings.NewReader(""), &stdout, &stderr, Options{}); err == nil {
		t.Error("expected diff missing head error")
	}
	if err := RunDiff(base, head, strings.NewReader(""), &stdout, &stderr, badScope); err == nil {
		t.Error("expected diff scope error")
	}
	if err := RunSBOMInfo(base, strings.NewReader(""), &stdout, &stderr, Options{InputFormat: "bad"}); err == nil {
		t.Error("expected invalid input-format error")
	}
}
