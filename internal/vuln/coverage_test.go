/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package vuln

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

func TestLoadFileAndEdgeCases(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := LoadFile(filepath.Join(dir, "missing.json"), 0); err == nil {
		t.Fatal("expected error for missing file")
	}
	if _, _, err := LoadFile(dir, 0); err == nil {
		t.Fatal("expected error for directory")
	}
	valid := filepath.Join(dir, "trivy.json")
	content := `{"Results":[{"Vulnerabilities":[
		{"VulnerabilityID":"CVE-1","PkgName":"lib","InstalledVersion":"1.0.0","Severity":"CRITICAL","PkgIdentifier":{"PURL":"pkg:npm/lib@1.0.0?vcs_url=x#sub"}},
		{"VulnerabilityID":"CVE-2","PkgName":"lib","InstalledVersion":"1.0.0","Severity":"LOW"},
		{"VulnerabilityID":"CVE-3","PkgName":"lib","InstalledVersion":"1.0.0","Severity":"MODERATE"},
		{"VulnerabilityID":"CVE-4","PkgName":"lib","InstalledVersion":"1.0.0","Severity":"UNKNOWN"}
	]}]}`
	if err := os.WriteFile(valid, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadFile(valid, 10); err == nil {
		t.Fatal("expected size limit error")
	}
	rep, findings, err := LoadFile(valid, 0)
	if err != nil || len(findings) != 4 {
		t.Fatalf("LoadFile failed: n=%d err=%v", len(findings), err)
	}

	doc := &sbom.Document{
		Format: sbom.InputFormatCycloneDX,
		Packages: []sbom.Package{
			{SPDXID: "lib", Name: "lib", VersionInfo: "1.0.0", ExternalRefs: []sbom.ExternalRef{{ReferenceType: "purl", ReferenceLocator: "pkg:npm/lib@1.0.0"}}},
		},
	}
	g, err := graph.BuildGraph(doc, graph.DefaultBuildOptions())
	if err != nil {
		t.Fatal(err)
	}
	Correlate(rep, findings, g)
	if rep.ByPackageID["lib"].MaxSeverity != "CRITICAL" || rep.ByPackageID["lib"].Count != 4 {
		t.Fatalf("unexpected correlation: %+v", rep.ByPackageID["lib"])
	}

	// Duplicate suppression and VEX name-only matching.
	findings = append(findings,
		Finding{ID: "CVE-1", Package: "lib", Version: "1.0.0", Status: "not_affected", Source: "openvex"},
		Finding{ID: "CVE-2", PURL: "pkg:npm/lib@1.0.0", Status: "fixed", Source: "openvex"},
		Finding{ID: "CVE-3", PURL: "pkg:npm/lib", Status: "not_affected", Source: "openvex"},
	)
	rep2 := &Report{Source: "mixed", TotalFindings: len(findings)}
	Correlate(rep2, findings, g)
	if rep2.SuppressedByVEX == 0 || !rep2.SuppressedByPackageID["lib"] {
		t.Fatalf("expected VEX suppression tracked, got %+v", rep2)
	}

	// Invalid inputs.
	for _, raw := range [][]byte{
		{0xff, 0xfe},
		[]byte("   "),
		[]byte("not json"),
		[]byte(`{"hello":"world"}`),
	} {
		if _, _, err := ParseBytes(raw); err == nil {
			t.Fatalf("expected ParseBytes error for %q", raw)
		}
	}
}

func TestSeverityAndPURLHelpers(t *testing.T) {
	if severityRank("CRITICAL") <= severityRank("HIGH") ||
		severityRank("HIGH") <= severityRank("MEDIUM") ||
		severityRank("MEDIUM") != severityRank("MODERATE") ||
		severityRank("MEDIUM") <= severityRank("LOW") ||
		severityRank("LOW") <= severityRank("") {
		t.Fatal("unexpected severity ranking")
	}
	if got := stripPURLQualifiers("pkg:npm/a@1.0?q=1#s"); got != "pkg:npm/a@1.0" {
		t.Fatalf("unexpected stripped PURL: %q", got)
	}
	if hasPURLVersion("pkg:npm/@scope/pkg") || !hasPURLVersion("pkg:npm/@scope/pkg@1.0.0") {
		t.Fatal("unexpected hasPURLVersion result")
	}
}
