/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package vuln

import (
	"testing"

	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

func TestParseAndCorrelateWithVEX(t *testing.T) {
	doc := &sbom.Document{
		Format: sbom.InputFormatCycloneDX,
		Packages: []sbom.Package{
			{
				SPDXID:      "zlib",
				Name:        "zlib",
				VersionInfo: "1.2.13",
				ExternalRefs: []sbom.ExternalRef{{
					ReferenceType:    "purl",
					ReferenceLocator: "pkg:generic/zlib@1.2.13",
				}},
			},
		},
	}
	g, err := graph.BuildGraph(doc, graph.DefaultBuildOptions())
	if err != nil {
		t.Fatal(err)
	}

	trivyJSON := `{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","PkgName":"zlib","InstalledVersion":"1.2.13","Severity":"HIGH","PkgIdentifier":{"PURL":"pkg:generic/zlib@1.2.13"}}]}]}`
	rep, findings, err := ParseBytes([]byte(trivyJSON))
	if err != nil || rep.Source != "trivy" || len(findings) != 1 {
		t.Fatalf("trivy parse failed: src=%s n=%d err=%v", rep.Source, len(findings), err)
	}
	Correlate(rep, findings, g)
	if rep.ByPackageID["zlib"].Count != 1 || rep.ByPackageID["zlib"].MaxSeverity != "HIGH" {
		t.Fatalf("unexpected correlation: %+v", rep.ByPackageID)
	}

	grypeJSON := `{"matches":[{"vulnerability":{"id":"CVE-2026-0002","severity":"Critical"},"artifact":{"name":"zlib","version":"1.2.13","purl":"pkg:generic/zlib@1.2.13"}}]}`
	rep2, f2, err := ParseBytes([]byte(grypeJSON))
	if err != nil || rep2.Source != "grype" || len(f2) != 1 {
		t.Fatalf("grype parse failed: %v", err)
	}

	osvJSON := `{"results":[{"packages":[{"package":{"name":"zlib","version":"1.2.13","purl":"pkg:generic/zlib@1.2.13"},"vulnerabilities":[{"id":"GHSA-1234","database_specific":{"severity":"MODERATE"}}]}]}]}`
	rep3, f3, err := ParseBytes([]byte(osvJSON))
	if err != nil || rep3.Source != "osv" || len(f3) != 1 {
		t.Fatalf("osv parse failed: %v", err)
	}

	vexJSON := `{"@context":"https://openvex.dev/ns/v0.2.0","statements":[{"vulnerability":{"name":"CVE-2026-0001"},"products":[{"@id":"pkg:generic/zlib@1.2.13"}],"status":"not_affected"}]}`
	vexRep, vexF, err := ParseBytes([]byte(vexJSON))
	if err != nil || vexRep.Source != "openvex" {
		t.Fatalf("vex parse failed: %v", err)
	}
	combined := append(append([]Finding(nil), findings...), vexF...)
	repSup := &Report{Source: "trivy", ByPackageID: make(map[string]PackageSummary)}
	Correlate(repSup, combined, g)
	if repSup.ByPackageID["zlib"].Count != 0 || repSup.SuppressedByVEX == 0 {
		t.Fatalf("expected VEX suppression, got %+v", repSup)
	}
}

func TestOpenVEXVersionScopedSuppression(t *testing.T) {
	doc := &sbom.Document{
		Format: sbom.InputFormatCycloneDX,
		Packages: []sbom.Package{
			{
				SPDXID:      "foo-1",
				Name:        "foo",
				VersionInfo: "1.0.0",
				ExternalRefs: []sbom.ExternalRef{{
					ReferenceType:    "purl",
					ReferenceLocator: "pkg:npm/foo@1.0.0",
				}},
			},
			{
				SPDXID:      "foo-2",
				Name:        "foo",
				VersionInfo: "2.0.0",
				ExternalRefs: []sbom.ExternalRef{{
					ReferenceType:    "purl",
					ReferenceLocator: "pkg:npm/foo@2.0.0",
				}},
			},
		},
	}
	g, err := graph.BuildGraph(doc, graph.DefaultBuildOptions())
	if err != nil {
		t.Fatal(err)
	}
	findings := []Finding{
		{ID: "CVE-2026-9999", Severity: "HIGH", Package: "foo", Version: "1.0.0", PURL: "pkg:npm/foo@1.0.0", Status: "affected", Source: "trivy"},
		{ID: "CVE-2026-9999", Severity: "HIGH", Package: "foo", Version: "2.0.0", PURL: "pkg:npm/foo@2.0.0", Status: "affected", Source: "trivy"},
		{ID: "CVE-2026-9999", PURL: "pkg:npm/foo@1.0.0", Status: "not_affected", Source: "openvex"},
	}
	rep := &Report{Source: "trivy", ByPackageID: make(map[string]PackageSummary)}
	Correlate(rep, findings, g)
	if rep.ByPackageID["foo-1"].Count != 0 {
		t.Errorf("expected foo@1.0.0 to be suppressed by VEX, got %+v", rep.ByPackageID["foo-1"])
	}
	if rep.ByPackageID["foo-2"].Count != 1 {
		t.Errorf("expected foo@2.0.0 NOT to be suppressed by foo@1.0.0 VEX, got %+v", rep.ByPackageID["foo-2"])
	}
}

func TestParseErrors(t *testing.T) {
	for _, raw := range []string{"", "not-json", `{"other": 1}`} {
		if _, _, err := ParseBytes([]byte(raw)); err == nil {
			t.Errorf("expected error for %q", raw)
		}
	}
}
