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
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestJSONSchemaV1Contract freezes the schemaVersion "v1" envelope and required
// top-level keys across every JSON-emitting chainrisk command ahead of v1.0.0.
func TestJSONSchemaV1Contract(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.cdx.json")
	headPath := filepath.Join(dir, "head.cdx.json")
	vulnPath := filepath.Join(dir, "trivy.json")
	policyPath := filepath.Join(dir, ".chainrisk.json")

	baseJSON := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"bom-ref":"app","name":"app","version":"1.0.0","purl":"pkg:npm/app@1.0.0"}},"components":[{"bom-ref":"lib","name":"lib\u001b[31m","version":"1.0.0","purl":"pkg:npm/lib@1.0.0"}],"dependencies":[{"ref":"app","dependsOn":["lib"]}]}`
	headJSON := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"bom-ref":"app","name":"app","version":"1.0.0","purl":"pkg:npm/app@1.0.0"}},"components":[{"bom-ref":"worker","name":"worker","version":"1.0.0","purl":"pkg:npm/worker@1.0.0"},{"bom-ref":"lib","name":"lib","version":"1.0.1","purl":"pkg:npm/lib@1.0.1"}],"dependencies":[{"ref":"app","dependsOn":["lib"]},{"ref":"worker","dependsOn":["lib"]}]}`
	vulnJSON := `{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2026-9999","PkgName":"lib","InstalledVersion":"1.0.0","Severity":"HIGH","PkgIdentifier":{"PURL":"pkg:npm/lib@1.0.0"}}]}]}`
	policyJSON := `{"scope":"runtime","failOnImpact":5,"ignore":[{"key":"pkg:npm/ok","reason":"waived","expires":"2030-01-01"}]}`

	for p, body := range map[string]string{
		basePath:   baseJSON,
		headPath:   headJSON,
		vulnPath:   vulnJSON,
		policyPath: policyJSON,
	} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	assertEnvelope := func(name string, raw []byte, wantCmd string, requiredKeys ...string) {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: invalid JSON: %v\n%s", name, err, raw)
		}
		if doc["schemaVersion"] != "v1" {
			t.Fatalf("%s: schemaVersion=%v, want v1", name, doc["schemaVersion"])
		}
		if doc["command"] != wantCmd {
			t.Fatalf("%s: command=%v, want %q", name, doc["command"], wantCmd)
		}
		for _, k := range requiredKeys {
			if _, ok := doc[k]; !ok {
				t.Fatalf("%s: missing required top-level key %q", name, k)
			}
		}
	}

	var out, errBuf bytes.Buffer
	opts := Options{Format: "json", VulnReportPath: vulnPath, Score: true}

	if err := RunSBOMInfo(basePath, nil, &out, &errBuf, opts); err != nil {
		t.Fatalf("inspect: %v", err)
	}
	assertEnvelope("inspect", out.Bytes(), "inspect", "diagnostics", "edges")

	out.Reset()
	if err := RunBlast(basePath, "lib", nil, &out, &errBuf, opts); err != nil {
		t.Fatalf("blast: %v", err)
	}
	assertEnvelope("blast", out.Bytes(), "blast", "scope", "result", "vulns", "policyFailed")
	// JSON output must preserve raw strings without terminal sanitization.
	if !strings.Contains(out.String(), `\u001b[31m`) {
		t.Fatalf("blast JSON unexpectedly sanitized raw component name:\n%s", out.String())
	}

	out.Reset()
	if err := RunChokepoints(basePath, nil, &out, &errBuf, opts); err != nil {
		t.Fatalf("chokepoints: %v", err)
	}
	assertEnvelope("chokepoints", out.Bytes(), "chokepoints", "scope", "top", "chokepoints", "vulns")

	out.Reset()
	if err := RunDiff(basePath, headPath, nil, &out, &errBuf, Options{Format: "json"}); err != nil {
		t.Fatalf("diff: %v", err)
	}
	assertEnvelope("diff", out.Bytes(), "diff", "result", "policyFailed")

	out.Reset()
	if err := RunMetrics(basePath, nil, &out, &errBuf, opts); err != nil {
		t.Fatalf("metrics: %v", err)
	}
	assertEnvelope("metrics", out.Bytes(), "metrics", "metrics")

	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	out.Reset()
	if err := RunPolicy("check", policyPath, &out, &errBuf, Options{Format: "json"}, false, now); err != nil {
		t.Fatalf("policy check: %v", err)
	}
	assertEnvelope("policy check", out.Bytes(), "policy check", "report")

	out.Reset()
	if err := RunPolicy("explain", policyPath, &out, &errBuf, Options{Format: "json"}, false, now); err != nil {
		t.Fatalf("policy explain: %v", err)
	}
	assertEnvelope("policy explain", out.Bytes(), "policy explain", "report")
}
