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
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunPolicyCheckAndExplain(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".chainrisk.json")
	data := `{
		"scope": "all",
		"includeContains": true,
		"failOnImpact": 5,
		"failOnCycles": true,
		"minPurlCoverage": 90,
		"ignore": [
			{"key": "pkg:npm/active", "reason": "triaged", "expires": "2030-01-01"},
			{"key": "pkg:npm/stale", "reason": "old waiver", "expires": "2020-01-01"}
		]
	}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	var stdout, stderr bytes.Buffer
	if err := RunPolicy("check", path, &stdout, &stderr, Options{NoColor: true}, false, now); err != nil {
		t.Fatalf("policy check failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "VALID") || !strings.Contains(stdout.String(), "expired: 1") {
		t.Fatalf("unexpected check output: %s", stdout.String())
	}

	// --fail-on-expired returns ErrPolicyFailed (exit 3).
	stdout.Reset()
	err := RunPolicy("check", path, &stdout, &stderr, Options{NoColor: true}, true, now)
	if !errors.Is(err, ErrPolicyFailed) {
		t.Fatalf("expected ErrPolicyFailed, got %v", err)
	}

	// Explain text output.
	stdout.Reset()
	if err := RunPolicy("explain", path, &stdout, &stderr, Options{NoColor: true}, false, now); err != nil {
		t.Fatalf("policy explain failed: %v", err)
	}
	for _, want := range []string{"CHAINRISK POLICY EXPLAIN", "THRESHOLDS", "ACTIVE WAIVERS", "EXPIRED WAIVERS", "pkg:npm/active", "pkg:npm/stale"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("missing %q in explain output:\n%s", want, stdout.String())
		}
	}

	// Explain JSON output uses schemaVersion v1.
	stdout.Reset()
	if err := RunPolicy("explain", path, &stdout, &stderr, Options{Format: "json"}, false, now); err != nil {
		t.Fatalf("policy explain json failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if doc["schemaVersion"] != "v1" || doc["command"] != "policy explain" {
		t.Fatalf("unexpected json header: %+v", doc)
	}

	// Invalid policy path.
	if err := RunPolicy("check", filepath.Join(dir, "missing.json"), &stdout, &stderr, Options{}, false, now); err == nil {
		t.Fatal("expected error for missing policy file")
	}
}

func TestPolicyScopeOverridePrecedence(t *testing.T) {
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.json")
	if err := os.WriteFile(auditPath, []byte(`{"extends":"audit-only"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	scopePath := filepath.Join(dir, "scope.json")
	if err := os.WriteFile(scopePath, []byte(`{"scope":"all"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var stderr bytes.Buffer

	// Unset scope inherits policy "scope": "all".
	opts := Options{PolicyPath: scopePath}
	if _, err := applyPolicy(&opts, &stderr); err != nil {
		t.Fatalf("applyPolicy scope failed: %v", err)
	}
	if opts.Scope != "all" {
		t.Fatalf("expected policy scope \"all\", got %q", opts.Scope)
	}

	// Unset scope inherits "extends": "audit-only" -> "all".
	opts = Options{PolicyPath: auditPath}
	if _, err := applyPolicy(&opts, &stderr); err != nil {
		t.Fatalf("applyPolicy audit-only failed: %v", err)
	}
	if opts.Scope != "all" {
		t.Fatalf("expected audit-only scope \"all\", got %q", opts.Scope)
	}

	// Explicit --scope=runtime overrides policy "scope": "all".
	opts = Options{PolicyPath: scopePath, Scope: "runtime", HasScope: true}
	if _, err := applyPolicy(&opts, &stderr); err != nil {
		t.Fatalf("applyPolicy explicit runtime failed: %v", err)
	}
	if opts.Scope != "runtime" {
		t.Fatalf("expected explicit scope \"runtime\" to override policy, got %q", opts.Scope)
	}

	// Direct Go caller passing Scope without HasScope also keeps its explicit scope.
	opts = Options{PolicyPath: scopePath, Scope: "dev"}
	if _, err := applyPolicy(&opts, &stderr); err != nil {
		t.Fatalf("applyPolicy caller scope failed: %v", err)
	}
	if opts.Scope != "dev" {
		t.Fatalf("expected caller scope \"dev\" to override policy, got %q", opts.Scope)
	}
}
