/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package format

import (
	"context"
	"strings"
	"testing"

	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

func TestMarkdownAndDOTCoverage(t *testing.T) {
	baseDoc := &sbom.Document{
		Format:      sbom.InputFormatCycloneDX,
		SpecVersion: "1.6",
		RootIDs:     []string{"app"},
		Packages: []sbom.Package{
			{SPDXID: "app", Name: "app", VersionInfo: "1.0.0", ExternalRefs: []sbom.ExternalRef{{ReferenceType: "purl", ReferenceLocator: "pkg:npm/app@1.0.0"}}},
			{SPDXID: "lib", Name: "lib", VersionInfo: "1.0.0", ExternalRefs: []sbom.ExternalRef{{ReferenceType: "purl", ReferenceLocator: "pkg:npm/lib@1.0.0"}}},
		},
		Relationships: []sbom.Relationship{
			{SpdxElementID: "app", RelatedSpdxElement: "lib", RelationshipType: "DEPENDS_ON"},
		},
	}
	headDoc := &sbom.Document{
		Format:      sbom.InputFormatCycloneDX,
		SpecVersion: "1.6",
		RootIDs:     []string{"app"},
		Packages: []sbom.Package{
			{SPDXID: "app", Name: "app", VersionInfo: "1.0.0", ExternalRefs: []sbom.ExternalRef{{ReferenceType: "purl", ReferenceLocator: "pkg:npm/app@1.0.0"}}},
			{SPDXID: "worker", Name: "worker", VersionInfo: "1.0.0", ExternalRefs: []sbom.ExternalRef{{ReferenceType: "purl", ReferenceLocator: "pkg:npm/worker@1.0.0"}}},
			{SPDXID: "lib", Name: "lib", VersionInfo: "1.0.1", ExternalRefs: []sbom.ExternalRef{{ReferenceType: "purl", ReferenceLocator: "pkg:npm/lib@1.0.1"}}},
		},
		Relationships: []sbom.Relationship{
			{SpdxElementID: "app", RelatedSpdxElement: "lib", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "worker", RelatedSpdxElement: "lib", RelationshipType: "DEPENDS_ON"},
		},
	}

	gBase, _ := graph.BuildGraph(baseDoc, graph.DefaultBuildOptions())
	gHead, _ := graph.BuildGraph(headDoc, graph.DefaultBuildOptions())
	blastRes, _ := gHead.BlastRadius(context.Background(), "lib", graph.BlastOptions{})
	blastRes.RiskScore = gHead.ComputeRiskScore(blastRes, graph.ScoreInput{MaxSeverity: "HIGH", VulnCount: 1})

	if md := InspectMarkdown(gHead.Diagnostics); !strings.Contains(md, "ChainRisk SBOM Summary") {
		t.Fatalf("unexpected InspectMarkdown: %s", md)
	}
	if md := BlastMarkdown(gHead, blastRes, true); !strings.Contains(md, "FAIL") || !strings.Contains(md, "Reachability Risk Score") {
		t.Fatalf("unexpected BlastMarkdown: %s", md)
	}
	if dot := BlastDOT(gHead, blastRes, 10); !strings.Contains(dot, "digraph") {
		t.Fatalf("unexpected BlastDOT: %s", dot)
	}
	diffRes, _ := graph.DiffGraphs(context.Background(), gBase, gHead, graph.BlastOptions{}, 2)
	if md := DiffMarkdown(diffRes, true); !strings.Contains(md, "newly impacted") || !strings.Contains(md, "Added") {
		t.Fatalf("unexpected DiffMarkdown: %s", md)
	}
	metrics, _ := gHead.ComputeMetrics(context.Background(), 5, graph.BlastOptions{})
	metrics.Vulns = &graph.VulnMetrics{Source: "trivy", TotalFindings: 1, MatchedPackages: 1, ReachablePackages: 1, OverallRiskScore: 50, OverallRiskLevel: "MEDIUM"}
	if md := MetricsMarkdown(metrics); !strings.Contains(md, "Vulnerability Exposure") || !strings.Contains(md, "Ecosystems") {
		t.Fatalf("unexpected MetricsMarkdown: %s", md)
	}
	if _, err := ParseFormat("xml"); err == nil {
		t.Fatal("expected error for invalid format")
	}
}
