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

func TestWriteCompletion(t *testing.T) {
	for _, sh := range []string{"bash", "zsh", "fish"} {
		var buf bytes.Buffer
		if err := WriteCompletion(&buf, sh); err != nil {
			t.Fatalf("WriteCompletion(%s) failed: %v", sh, err)
		}
		if !strings.Contains(buf.String(), "chainrisk") {
			t.Errorf("completion %s missing chainrisk", sh)
		}
	}
	var buf bytes.Buffer
	if err := WriteCompletion(&buf, "pwsh"); err == nil {
		t.Errorf("expected error for unsupported shell")
	}
}

func TestInspectQualityGatesAndPolicy(t *testing.T) {
	dir := t.TempDir()
	sbomPath := filepath.Join(dir, "cycle.json")
	if err := os.WriteFile(sbomPath, []byte(`{
		"spdxVersion": "SPDX-2.3",
		"packages": [
			{"SPDXID": "A", "name": "a"},
			{"SPDXID": "B", "name": "b"}
		],
		"relationships": [
			{"spdxElementId": "A", "relatedSpdxElement": "B", "relationshipType": "DEPENDS_ON"},
			{"spdxElementId": "B", "relatedSpdxElement": "A", "relationshipType": "DEPENDS_ON"},
			{"spdxElementId": "A", "relatedSpdxElement": "MISSING", "relationshipType": "DEPENDS_ON"}
		]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	err := RunSBOMInfo(sbomPath, nil, &out, &errBuf, Options{FailOnCycles: true, Format: "markdown"})
	if !errors.Is(err, ErrPolicyFailed) {
		t.Fatalf("expected ErrPolicyFailed for cycles, got %v", err)
	}
	if !strings.Contains(out.String(), "### ChainRisk SBOM Summary") {
		t.Errorf("expected markdown output, got %s", out.String())
	}

	out.Reset()
	err = RunSBOMInfo(sbomPath, nil, &out, &errBuf, Options{FailOnDangling: true})
	if !errors.Is(err, ErrPolicyFailed) {
		t.Fatalf("expected ErrPolicyFailed for dangling, got %v", err)
	}

	out.Reset()
	err = RunSBOMInfo(sbomPath, nil, &out, &errBuf, Options{HasMinPURLCoverage: true, MinPURLCoverage: 50})
	if !errors.Is(err, ErrPolicyFailed) {
		t.Fatalf("expected ErrPolicyFailed for min-purl-coverage, got %v", err)
	}
}
