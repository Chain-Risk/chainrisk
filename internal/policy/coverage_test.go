/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package policy

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadFileAndValidationEdgeCases(t *testing.T) {
	dir := t.TempDir()

	// Missing file and directory.
	if _, err := LoadFile(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("expected error for missing file")
	}
	if _, err := LoadFile(dir); err == nil {
		t.Fatal("expected error for directory")
	}

	// Oversized file.
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, bytes.Repeat([]byte(" "), maxPolicyBytes+10), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(big); err == nil {
		t.Fatal("expected error for oversized policy file")
	}

	// Valid file.
	valid := filepath.Join(dir, "policy.json")
	data := `{"scope":"runtime","failOnImpact":5,"minPurlCoverage":90,"ignore":[{"key":"pkg:npm/foo","reason":"accepted","expires":"2030-01-01"},{"key":"pkg:npm/old","reason":"expired","expires":"2020-01-01T00:00:00Z"}]}`
	if err := os.WriteFile(valid, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(valid)
	if err != nil {
		t.Fatalf("LoadFile valid failed: %v", err)
	}
	active, warnings := cfg.ActiveWaivers(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	if _, ok := active["pkg:npm/foo"]; !ok {
		t.Fatalf("expected active waiver for pkg:npm/foo")
	}
	if len(warnings) != 1 {
		t.Fatalf("expected 1 expiry warning, got %v", warnings)
	}

	// Nil receiver.
	var nilCfg *Config
	if act, warns := nilCfg.ActiveWaivers(time.Now()); len(act) != 0 || len(warns) != 0 {
		t.Fatalf("unexpected nil ActiveWaivers result: %v %v", act, warns)
	}

	// Invalid expiry inside ActiveWaivers directly.
	badCfg := &Config{Ignore: []Waiver{{Key: "pkg:npm/bad", Expires: "not-a-date"}}}
	if _, warns := badCfg.ActiveWaivers(time.Now()); len(warns) != 1 {
		t.Fatalf("expected warning for invalid expiry, got %v", warns)
	}

	// Invalid ParseBytes cases.
	for _, raw := range []string{
		`{"scope":"runtime"} {"extra":true}`,
		`{"minPurlCoverage":150}`,
		`{"ignore":[{"key":"  "}]}`,
		`{"ignore":[{"key":"pkg:npm/a","expires":"bad"}]}`,
		`{"unknownField":1}`,
	} {
		if _, err := ParseBytes([]byte(raw)); err == nil {
			t.Fatalf("expected error for invalid policy %s", raw)
		}
	}
}
