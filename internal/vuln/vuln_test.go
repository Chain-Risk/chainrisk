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
