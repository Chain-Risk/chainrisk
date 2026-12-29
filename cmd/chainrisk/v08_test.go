/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV08SubcommandsAndFlags(t *testing.T) {
	dir := t.TempDir()
	sbomPath := filepath.Join(dir, "app.cdx.json")
	sbomJSON := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"bom-ref":"app","name":"app","version":"1.0.0","purl":"pkg:npm/app@1.0.0"}},"components":[{"bom-ref":"lib","name":"lib","version":"1.0.0","purl":"pkg:npm/lib@1.0.0"}],"dependencies":[{"ref":"app","dependsOn":["lib"]}]}`
	if err := os.WriteFile(sbomPath, []byte(sbomJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, ".chainrisk.json")
	policyJSON := `{"scope":"runtime","failOnImpact":5,"ignore":[{"key":"pkg:npm/old","reason":"stale","expires":"2020-01-01"}]}`
	if err := os.WriteFile(policyPath, []byte(policyJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	// metrics help, valid run, and invalid flags.
	if code := run([]string{"metrics", "--help"}, nil, &stdout, &stderr); code != ExitOK || !strings.Contains(stderr.String(), "chainrisk metrics") {
		t.Fatalf("metrics --help failed: code=%d err=%s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"metrics", "--no-color", "--top=3", sbomPath}, nil, &stdout, &stderr); code != ExitOK || !strings.Contains(stdout.String(), "Developer Metrics") {
		t.Fatalf("metrics failed: code=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}
	if code := run([]string{"metrics", "--depth-decay=2.0", sbomPath}, nil, &stdout, &stderr); code != ExitUsage {
		t.Fatalf("expected ExitUsage for bad depth-decay, got %d", code)
	}
	if code := run([]string{"metrics", "--top=-1", sbomPath}, nil, &stdout, &stderr); code != ExitUsage {
		t.Fatalf("expected ExitUsage for negative top, got %d", code)
	}

	// blast --score and invalid --depth-decay.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"blast", "--no-color", "--score", "--target=lib", sbomPath}, nil, &stdout, &stderr); code != ExitOK || !strings.Contains(stdout.String(), "Reachability Risk:") {
		t.Fatalf("blast --score failed: code=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}
	if code := run([]string{"blast", "--score", "--depth-decay=0", "--target=lib", sbomPath}, nil, &stdout, &stderr); code != ExitUsage {
		t.Fatalf("expected ExitUsage for zero depth-decay, got %d", code)
	}

	// policy help, check, check --fail-on-expired, explain, and usage errors.
	stderr.Reset()
	if code := run([]string{"policy", "--help"}, nil, &stdout, &stderr); code != ExitOK || !strings.Contains(stderr.String(), "chainrisk policy check") {
		t.Fatalf("policy --help failed: code=%d err=%s", code, stderr.String())
	}
	if code := run([]string{"policy"}, nil, &stdout, &stderr); code != ExitUsage {
		t.Fatalf("expected ExitUsage for bare policy, got %d", code)
	}
	if code := run([]string{"policy", "bogus", policyPath}, nil, &stdout, &stderr); code != ExitUsage {
		t.Fatalf("expected ExitUsage for unknown policy subcommand, got %d", code)
	}
	if code := run([]string{"policy", "check", "--format=sarif", policyPath}, nil, &stdout, &stderr); code != ExitUsage {
		t.Fatalf("expected ExitUsage for invalid policy format, got %d", code)
	}
	stdout.Reset()
	if code := run([]string{"policy", "check", "--no-color", policyPath}, nil, &stdout, &stderr); code != ExitOK {
		t.Fatalf("policy check failed: code=%d", code)
	}
	if code := run([]string{"policy", "check", "--fail-on-expired", policyPath}, nil, &stdout, &stderr); code != ExitPolicyFailed {
		t.Fatalf("expected ExitPolicyFailed for expired waiver, got %d", code)
	}
	stdout.Reset()
	if code := run([]string{"policy", "explain", "--format=json", policyPath}, nil, &stdout, &stderr); code != ExitOK || !strings.Contains(stdout.String(), `"policy explain"`) {
		t.Fatalf("policy explain json failed: code=%d out=%s", code, stdout.String())
	}

	// inspect --min-purl-coverage exercises optionalFloatFlag.
	if code := run([]string{"inspect", "--min-purl-coverage=50", sbomPath}, nil, &stdout, &stderr); code != ExitOK {
		t.Fatalf("inspect --min-purl-coverage=50 failed: code=%d", code)
	}
	if code := run([]string{"inspect", "--min-purl-coverage=120", sbomPath}, nil, &stdout, &stderr); code != ExitUsage {
		t.Fatalf("expected ExitUsage for min-purl-coverage > 100, got %d", code)
	}
}
