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

const sampleSBOM = "../../testdata/sample.json"

func TestExitCodeConstants(t *testing.T) {
	if ExitOK != 0 || ExitError != 1 || ExitUsage != 2 || ExitPolicyFailed != 3 || ExitLimitExceeded != 4 {
		t.Fatalf("unexpected exit codes: %d %d %d %d %d", ExitOK, ExitError, ExitUsage, ExitPolicyFailed, ExitLimitExceeded)
	}
}

func TestRunVersion(t *testing.T) {
	origV, origC, origD := Version, Commit, Date
	Version, Commit, Date = "v0.2.0", "abc1234", "2026-12-22"
	defer func() { Version, Commit, Date = origV, origC, origD }()

	var stdout, stderr bytes.Buffer
	code := run([]string{"version"}, strings.NewReader(""), &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("exit code = %d, want %d (stderr=%q)", code, ExitOK, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("expected empty stderr, got %q", stderr.String())
	}
	want := "chainrisk v0.2.0 (commit: abc1234, date: 2026-12-22)\n"
	if stdout.String() != want {
		t.Errorf("stdout = %q, want %q", stdout.String(), want)
	}

	// Extra positional arg must fail with exit 2.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"version", "extra"}, strings.NewReader(""), &stdout, &stderr); code != ExitUsage {
		t.Errorf("version extra exit code = %d, want %d", code, ExitUsage)
	}
	if stdout.Len() != 0 || stderr.Len() == 0 {
		t.Errorf("expected stderr-only output, stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestRunSBOMInfoAndInspectAlias(t *testing.T) {
	t.Setenv("NO_COLOR", "1")

	var out1, err1 bytes.Buffer
	if code := run([]string{"sbom-info", sampleSBOM}, strings.NewReader(""), &out1, &err1); code != ExitOK {
		t.Fatalf("sbom-info exit = %d, stderr=%q", code, err1.String())
	}
	var out2, err2 bytes.Buffer
	if code := run([]string{"--no-color", "inspect", sampleSBOM}, strings.NewReader(""), &out2, &err2); code != ExitOK {
		t.Fatalf("inspect exit = %d, stderr=%q", code, err2.String())
	}
	if err1.String() != err2.String() {
		t.Errorf("inspect stderr differs from sbom-info:\n%s\nvs\n%s", err1.String(), err2.String())
	}
	if out1.String() != out2.String() {
		t.Errorf("inspect output differs from sbom-info:\n%s\nvs\n%s", out1.String(), out2.String())
	}
	if strings.Contains(out1.String(), "\x1b") {
		t.Errorf("unexpected escape sequence with NO_COLOR=1: %q", out1.String())
	}

	// Trailing --no-color after <file> is also accepted.
	var out3, err3 bytes.Buffer
	if code := run([]string{"sbom-info", sampleSBOM, "--no-color"}, strings.NewReader(""), &out3, &err3); code != ExitOK {
		t.Errorf("sbom-info trailing --no-color exit = %d, stderr=%q", code, err3.String())
	}
}

func TestRunBlastFlagForms(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{name: "file then --target=", args: []string{"blast", sampleSBOM, "--target=zlib"}},
		{name: "file then --target space", args: []string{"blast", sampleSBOM, "--target", "zlib"}},
		{name: "--target= then file", args: []string{"blast", "--target=zlib", sampleSBOM}},
		{name: "--target space then file", args: []string{"blast", "--target", "zlib", sampleSBOM}},
		{name: "global and trailing --no-color", args: []string{"--no-color", "blast", "--target=zlib", sampleSBOM, "--no-color"}},
		{name: "scope runtime explicit", args: []string{"blast", "--scope=runtime", "--target=SPDXRef-zlib", sampleSBOM}},
		{name: "fail-on-impact below threshold passes", args: []string{"blast", "--fail-on-impact=3", "--target=zlib", sampleSBOM}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, strings.NewReader(""), &stdout, &stderr)
			if code != ExitOK {
				t.Fatalf("exit code = %d, want %d (stderr=%q)", code, ExitOK, stderr.String())
			}
			if !strings.Contains(stdout.String(), "BLAST RADIUS") {
				t.Errorf("unexpected stdout: %q", stdout.String())
			}
		})
	}
}

func TestRunFlagShapedFileAfterDoubleDash(t *testing.T) {
	dir := t.TempDir()
	dashFile := filepath.Join(dir, "-weird.json")
	data, err := os.ReadFile(sampleSBOM)
	if err != nil {
		t.Fatalf("read sample: %v", err)
	}
	if err = os.WriteFile(dashFile, data, 0o600); err != nil {
		t.Fatalf("write dash file: %v", err)
	}
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	var stdout, stderr bytes.Buffer
	code := run([]string{"sbom-info", "--", "-weird.json"}, strings.NewReader(""), &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("exit code = %d, want %d (stderr=%q)", code, ExitOK, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"blast", "--target=zlib", "--", "-weird.json"}, strings.NewReader(""), &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("blast after -- exit code = %d, want %d (stderr=%q)", code, ExitOK, stderr.String())
	}
}

func TestRunErrorAndUsageExitCodes(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		wantCode int
	}{
		{name: "no args", args: nil, wantCode: ExitUsage},
		{name: "unknown command", args: []string{"nope\x1b[31m\r\n"}, wantCode: ExitUsage},
		{name: "unknown global flag", args: []string{"--bogus"}, wantCode: ExitUsage},
		{name: "sbom-info missing file", args: []string{"sbom-info"}, wantCode: ExitUsage},
		{name: "sbom-info extra arg", args: []string{"sbom-info", sampleSBOM, "extra.json"}, wantCode: ExitUsage},
		{name: "sbom-info unknown flag", args: []string{"sbom-info", sampleSBOM, "--nope"}, wantCode: ExitUsage},
		{name: "sbom-info invalid scope", args: []string{"sbom-info", "--scope=bogus", sampleSBOM}, wantCode: ExitUsage},
		{name: "sbom-info flag-shaped file without --", args: []string{"sbom-info", "-weird.json"}, wantCode: ExitUsage},
		{name: "sbom-info extra arg after --", args: []string{"sbom-info", "--", "-a.json", "b.json"}, wantCode: ExitUsage},
		{name: "blast missing args", args: []string{"blast"}, wantCode: ExitUsage},
		{name: "blast missing target", args: []string{"blast", sampleSBOM}, wantCode: ExitUsage},
		{name: "blast empty target", args: []string{"blast", sampleSBOM, "--target="}, wantCode: ExitUsage},
		{name: "blast duplicate target before and after", args: []string{"blast", "--target=a", sampleSBOM, "--target=b"}, wantCode: ExitUsage},
		{name: "blast duplicate target together", args: []string{"blast", sampleSBOM, "--target=a", "--target=b"}, wantCode: ExitUsage},
		{name: "blast unknown flag", args: []string{"blast", sampleSBOM, "--targe=zlib"}, wantCode: ExitUsage},
		{name: "blast flag-shaped file without --", args: []string{"blast", "--target=zlib", "-weird.json"}, wantCode: ExitUsage},
		{name: "blast positional --target after --", args: []string{"blast", "--", "-weird.json", "--target=zlib"}, wantCode: ExitUsage},
		{name: "blast extra positional", args: []string{"blast", sampleSBOM, "extra.json", "--target=zlib"}, wantCode: ExitUsage},
		{name: "blast unknown target exits 1", args: []string{"blast", sampleSBOM, "--target=nonexistent"}, wantCode: ExitError},
		{name: "blast fail-on-impact met exits 3", args: []string{"blast", sampleSBOM, "--target=zlib", "--fail-on-impact=2"}, wantCode: ExitPolicyFailed},
		{name: "sbom-info max-nodes exceeded exits 4", args: []string{"sbom-info", "--max-nodes=2", sampleSBOM}, wantCode: ExitLimitExceeded},
		{name: "sbom-info missing file on disk", args: []string{"sbom-info", "does-not-exist.json"}, wantCode: ExitError},
		{name: "blast missing file on disk", args: []string{"blast", "does-not-exist.json", "--target=zlib"}, wantCode: ExitError},
		{name: "sbom-info negative max-file-size", args: []string{"sbom-info", "--max-file-size=-1", sampleSBOM}, wantCode: ExitUsage},
		{name: "blast negative max-file-size", args: []string{"blast", "--max-file-size=-1", "--target=zlib", sampleSBOM}, wantCode: ExitUsage},
		{name: "sbom-info limit exceeded exits 4", args: []string{"sbom-info", "--max-file-size=8", sampleSBOM}, wantCode: ExitLimitExceeded},
		{name: "blast limit exceeded exits 4", args: []string{"blast", "--max-file-size=8", "--target=zlib", sampleSBOM}, wantCode: ExitLimitExceeded},
		{name: "sbom-info empty stdin errors cleanly", args: []string{"sbom-info", "-"}, wantCode: ExitError},
		{name: "blast empty stdin errors cleanly", args: []string{"blast", "-", "--target=zlib"}, wantCode: ExitError},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, strings.NewReader(""), &stdout, &stderr)
			if code != tc.wantCode {
				t.Errorf("exit code = %d, want %d (stdout=%q stderr=%q)", code, tc.wantCode, stdout.String(), stderr.String())
			}
			if tc.wantCode != ExitPolicyFailed && stdout.Len() != 0 {
				t.Errorf("expected empty stdout on error, got %q", stdout.String())
			}
			if stderr.Len() == 0 {
				t.Errorf("expected non-empty stderr on error")
			}
			if strings.Contains(stderr.String(), "\x1b") || strings.Contains(stderr.String(), "\r") {
				t.Errorf("stderr contains unsanitized control bytes: %q", stderr.String())
			}
		})
	}
}

func TestRunStdinValidAndRootDirFlag(t *testing.T) {
	data, err := os.ReadFile(sampleSBOM)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"sbom-info", "-"}, bytes.NewReader(data), &stdout, &stderr); code != ExitOK {
		t.Fatalf("stdin sbom-info exit = %d, stderr=%q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"blast", "-", "--target=zlib"}, bytes.NewReader(data), &stdout, &stderr); code != ExitOK {
		t.Fatalf("stdin blast exit = %d, stderr=%q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"sbom-info", "--root-dir=../../testdata", "--no-follow", "sample.json"}, strings.NewReader(""), &stdout, &stderr); code != ExitOK {
		t.Fatalf("root-dir sbom-info exit = %d, stderr=%q", code, stderr.String())
	}
}

func TestHelpOutput(t *testing.T) {
	for _, args := range [][]string{
		{"--help"},
		{"-h"},
		{"sbom-info", "--help"},
		{"inspect", "-h"},
		{"blast", "--help"},
		{"version", "--help"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(args, strings.NewReader(""), &stdout, &stderr)
			if code != ExitOK {
				t.Fatalf("exit code = %d, want %d", code, ExitOK)
			}
			if stdout.Len() != 0 {
				t.Errorf("expected help on stderr with empty stdout, got stdout=%q", stdout.String())
			}
			help := stderr.String()
			if !strings.Contains(help, "Exit Codes:") || !strings.Contains(help, "0  Success") || (!strings.Contains(help, "2  Invalid usage or flags") && !strings.Contains(help, "2  Usage")) {
				t.Errorf("help missing exit code docs: %q", help)
			}
			if args[0] != "version" && (!strings.Contains(help, "'-'") || !strings.Contains(help, "--no-color") || !strings.Contains(help, "NO_COLOR")) {
				t.Errorf("help missing stdin/color docs: %q", help)
			}
		})
	}
}

func TestPhase4OutputsChokepointsDiffAndSafeOut(t *testing.T) {
	// JSON, SARIF, Mermaid, --show-paths, --quiet
	for _, args := range [][]string{
		{"inspect", "--format=json", "--quiet", sampleSBOM},
		{"inspect", "--format=sarif", sampleSBOM},
		{"inspect", "--format=mermaid", "--max-diagram-nodes=2", sampleSBOM},
		{"blast", "--target=zlib", "--show-paths", sampleSBOM},
		{"blast", "--target=zlib", "--format=json", sampleSBOM},
		{"blast", "--target=zlib", "--format=sarif", sampleSBOM},
		{"blast", "--target=zlib", "--format=mermaid", sampleSBOM},
		{"chokepoints", "--top=2", sampleSBOM},
		{"chokepoints", "--format=json", sampleSBOM},
		{"diff", sampleSBOM, sampleSBOM},
		{"diff", "--format=json", sampleSBOM, sampleSBOM},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, strings.NewReader(""), &stdout, &stderr); code != ExitOK {
			t.Errorf("args=%v exit=%d want=0 stderr=%q", args, code, stderr.String())
		}
		if stdout.Len() == 0 {
			t.Errorf("args=%v expected non-empty stdout", args)
		}
		if args[0] == "inspect" && len(args) > 2 && args[2] == "--quiet" && stderr.Len() != 0 {
			t.Errorf("expected empty stderr with --quiet, got %q", stderr.String())
		}
	}

	// Help text for new subcommands.
	for _, cmd := range []string{"chokepoints", "diff"} {
		var stdout, stderr bytes.Buffer
		if code := run([]string{cmd, "--help"}, strings.NewReader(""), &stdout, &stderr); code != ExitOK {
			t.Errorf("%s --help exit=%d", cmd, code)
		}
	}

	// Reject stdin on both sides of diff.
	var stdout, stderr bytes.Buffer
	if code := run([]string{"diff", "-", "-"}, strings.NewReader(""), &stdout, &stderr); code != ExitUsage {
		t.Errorf("diff - - exit=%d, want %d", code, ExitUsage)
	}

	// diff --fail-on-new-high-impact returns exit 3.
	dir := t.TempDir()
	base := filepath.Join(dir, "base.json")
	head := filepath.Join(dir, "head.json")
	_ = os.WriteFile(base, []byte(`{"packages":[{"SPDXID":"a","name":"a"}],"relationships":[]}`), 0o600)
	_ = os.WriteFile(head, []byte(`{"packages":[{"SPDXID":"a","name":"a"},{"SPDXID":"b","name":"b"}],"relationships":[{"spdxElementId":"b","relatedSpdxElement":"a","relationshipType":"DEPENDS_ON"}]}`), 0o600)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"diff", "--fail-on-new-high-impact=1", base, head}, strings.NewReader(""), &stdout, &stderr); code != ExitPolicyFailed {
		t.Errorf("diff policy exit=%d, want %d (stderr=%q)", code, ExitPolicyFailed, stderr.String())
	}

	// --output atomic write succeeds and refuses symlink overwrite.
	outFile := filepath.Join(dir, "out.json")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"blast", "--target=zlib", "--format=json", "--output=" + outFile, sampleSBOM}, strings.NewReader(""), &stdout, &stderr); code != ExitOK {
		t.Fatalf("--output write failed: exit=%d stderr=%q", code, stderr.String())
	}
	if _, err := os.Stat(outFile); err != nil {
		t.Fatalf("expected output file: %v", err)
	}

	// Symlink check on Unix.
	sym := filepath.Join(dir, "sym.json")
	if err := os.Symlink(outFile, sym); err == nil {
		stdout.Reset()
		stderr.Reset()
		if code := run([]string{"inspect", "--format=json", "--output=" + sym, sampleSBOM}, strings.NewReader(""), &stdout, &stderr); code != ExitError {
			t.Errorf("expected symlink refusal exit 1, got %d (stderr=%q)", code, stderr.String())
		}
	}
}

func TestPhase5CycloneDXAndCrossFormatDiff(t *testing.T) {
	cdxSample := "../../testdata/sample-cdx-1.6.json"
	xmlSample := "../../testdata/sample.xml"

	for _, args := range [][]string{
		{"inspect", cdxSample},
		{"inspect", "--input-format=cyclonedx", "--format=json", cdxSample},
		{"blast", "--target=zlib", cdxSample},
		{"chokepoints", "--top=2", cdxSample},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, strings.NewReader(""), &stdout, &stderr); code != ExitOK {
			t.Errorf("args=%v exit=%d stderr=%q", args, code, stderr.String())
		}
	}

	// Cross-format diff emits warning on stderr.
	var stdout, stderr bytes.Buffer
	if code := run([]string{"diff", sampleSBOM, cdxSample}, strings.NewReader(""), &stdout, &stderr); code != ExitOK {
		t.Fatalf("cross-format diff exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "cross-format diff") {
		t.Errorf("expected cross-format diff warning, got stderr=%q", stderr.String())
	}

	// XML exits 1 with JSON-only hint.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"inspect", xmlSample}, strings.NewReader(""), &stdout, &stderr); code != ExitError {
		t.Errorf("xml inspect exit=%d, want %d", code, ExitError)
	}
	if !strings.Contains(stderr.String(), "JSON") {
		t.Errorf("expected JSON-only hint for XML, got stderr=%q", stderr.String())
	}
}

func TestPolicyScopeOverrideCLI(t *testing.T) {
	dir := t.TempDir()
	scopePolicy := filepath.Join(dir, "scope.json")
	if err := os.WriteFile(scopePolicy, []byte(`{"scope":"all"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	auditPolicy := filepath.Join(dir, "audit.json")
	if err := os.WriteFile(auditPolicy, []byte(`{"extends":"audit-only"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		args      []string
		wantCode  int
		wantScope string
	}{
		{
			name:      "policy scope applies when --scope omitted",
			args:      []string{"inspect", "--policy=" + scopePolicy, "--format=json", sampleSBOM},
			wantCode:  ExitOK,
			wantScope: `"scope": "all"`,
		},
		{
			name:      "audit-only extends applies all scope when --scope omitted",
			args:      []string{"inspect", "--policy=" + auditPolicy, "--format=json", sampleSBOM},
			wantCode:  ExitOK,
			wantScope: `"scope": "all"`,
		},
		{
			name:      "explicit --scope=runtime overrides policy scope",
			args:      []string{"inspect", "--policy=" + scopePolicy, "--scope=runtime", "--format=json", sampleSBOM},
			wantCode:  ExitOK,
			wantScope: `"scope": "runtime"`,
		},
		{
			name:     "explicit empty --scope fails with exit 2",
			args:     []string{"inspect", "--scope=", "--format=json", sampleSBOM},
			wantCode: ExitUsage,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, strings.NewReader(""), &stdout, &stderr)
			if code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d (stderr=%q)", code, tc.wantCode, stderr.String())
			}
			if tc.wantScope != "" && !strings.Contains(stdout.String(), tc.wantScope) {
				t.Fatalf("expected %s in output:\n%s", tc.wantScope, stdout.String())
			}
		})
	}
}
