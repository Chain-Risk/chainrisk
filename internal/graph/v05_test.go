/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package graph

import (
	"context"
	"testing"

	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

func TestComputeRiskScoreFactorsAndVEX(t *testing.T) {
	doc := &sbom.Document{
		Format:      sbom.InputFormatSPDX,
		SpecVersion: "SPDX-2.3",
		Packages: []sbom.Package{
			{SPDXID: "app", Name: "app", VersionInfo: "1.0.0"},
			{SPDXID: "mid", Name: "mid", VersionInfo: "1.0.0"},
			{SPDXID: "lib", Name: "lib", VersionInfo: "1.0.0"},
			{SPDXID: "devtool", Name: "devtool", VersionInfo: "1.0.0"},
		},
		Relationships: []sbom.Relationship{
			{SpdxElementID: "app", RelatedSpdxElement: "mid", RelationshipType: "STATIC_LINK"},
			{SpdxElementID: "mid", RelatedSpdxElement: "lib", RelationshipType: "STATIC_LINK"},
			{SpdxElementID: "devtool", RelatedSpdxElement: "lib", RelationshipType: "DEV_DEPENDENCY_OF"},
		},
	}
	opts := DefaultBuildOptions()
	opts.Scope = ScopeAll
	g, err := BuildGraph(doc, opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := g.EdgeType("app", "mid"); got != "STATIC_LINK" {
		t.Fatalf("expected STATIC_LINK edge type, got %q", got)
	}

	res, err := g.BlastRadius(context.Background(), "lib", BlastOptions{})
	if err != nil {
		t.Fatal(err)
	}
	crit := g.ComputeRiskScore(res, ScoreInput{MaxSeverity: "CRITICAL", VulnCount: 1})
	low := g.ComputeRiskScore(res, ScoreInput{MaxSeverity: "LOW", VulnCount: 1})
	base := g.ComputeRiskScore(res, ScoreInput{})
	vex := g.ComputeRiskScore(res, ScoreInput{SuppressedByVEX: true})

	if crit.Score <= low.Score || low.Score <= base.Score {
		t.Fatalf("expected critical > low > baseline scores, got crit=%.1f low=%.1f base=%.1f", crit.Score, low.Score, base.Score)
	}
	if vex.Score != 0 || !vex.SuppressedByVEX || vex.Level != "MINIMAL" {
		t.Fatalf("expected VEX-suppressed score to be 0 MINIMAL, got %+v", vex)
	}
	if crit.AvgDepthDecay >= 1.0 || crit.AvgDepthDecay <= 0 {
		t.Fatalf("expected depth decay in (0, 1), got %.3f", crit.AvgDepthDecay)
	}
	if crit.AvgLinkWeight >= 1.0 || crit.AvgLinkWeight <= 0 {
		t.Fatalf("expected mixed link weights in (0, 1), got %.3f", crit.AvgLinkWeight)
	}
}

func TestLinkWeightAndSeverityMultiplier(t *testing.T) {
	if LinkWeight("STATIC_LINK") <= LinkWeight("DEPENDS_ON") {
		t.Fatalf("expected STATIC_LINK > DEPENDS_ON")
	}
	if LinkWeight("DEPENDS_ON") <= LinkWeight("DEV_DEPENDENCY_OF") {
		t.Fatalf("expected DEPENDS_ON > DEV_DEPENDENCY_OF")
	}
	if SeverityMultiplier("CRITICAL") <= SeverityMultiplier("HIGH") ||
		SeverityMultiplier("HIGH") <= SeverityMultiplier("MEDIUM") ||
		SeverityMultiplier("MEDIUM") <= SeverityMultiplier("LOW") {
		t.Fatalf("unexpected severity ordering")
	}
}

func TestComputeMetricsAndEcosystems(t *testing.T) {
	doc := &sbom.Document{
		Format:      sbom.InputFormatCycloneDX,
		SpecVersion: "1.5",
		RootIDs:     []string{"app"},
		Packages: []sbom.Package{
			{SPDXID: "app", Name: "shop-web", VersionInfo: "1.0.0", ExternalRefs: []sbom.ExternalRef{{ReferenceType: "purl", ReferenceLocator: "pkg:npm/shop-web@1.0.0"}}},
			{SPDXID: "api", Name: "checkout-api", VersionInfo: "2.0.0", ExternalRefs: []sbom.ExternalRef{{ReferenceType: "purl", ReferenceLocator: "pkg:golang/example.com/api@2.0.0"}}},
			{SPDXID: "util", Name: "lodash", VersionInfo: "4.17.21", ExternalRefs: []sbom.ExternalRef{{ReferenceType: "purl", ReferenceLocator: "pkg:npm/lodash@4.17.21"}}},
			{SPDXID: "deep", Name: "tiny", VersionInfo: "0.1.0"},
		},
		Relationships: []sbom.Relationship{
			{SpdxElementID: "app", RelatedSpdxElement: "api", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "api", RelatedSpdxElement: "util", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "util", RelatedSpdxElement: "deep", RelationshipType: "DEPENDS_ON"},
		},
	}
	g, err := BuildGraph(doc, DefaultBuildOptions())
	if err != nil {
		t.Fatal(err)
	}
	m, err := g.ComputeMetrics(context.Background(), 3, BlastOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if m.PackageCount != 4 || m.EdgeCount != 3 || m.RootCount != 1 {
		t.Fatalf("unexpected counts: %+v", m)
	}
	if m.MaxDepth != 3 || m.DirectDepCount != 1 || m.TransitiveDepCount != 2 || m.AmplificationRatio != 2 {
		t.Fatalf("unexpected depth/amplification metrics: max=%d direct=%d trans=%d amp=%.2f",
			m.MaxDepth, m.DirectDepCount, m.TransitiveDepCount, m.AmplificationRatio)
	}
	if m.PURLCoveragePct != 75 || m.VersionCoveragePct != 100 {
		t.Fatalf("unexpected hygiene metrics: purl=%.1f ver=%.1f", m.PURLCoveragePct, m.VersionCoveragePct)
	}
	if len(m.Ecosystems) != 3 || m.Ecosystems[0].Name != "npm" || m.Ecosystems[0].Count != 2 {
		t.Fatalf("unexpected ecosystems: %+v", m.Ecosystems)
	}
	if m.HealthGrade == "" || len(m.Insights) == 0 {
		t.Fatalf("expected health grade and insights, got grade=%q insights=%d", m.HealthGrade, len(m.Insights))
	}
	if !g.ReachableFromRoots()["deep"] {
		t.Fatalf("expected deep to be reachable from root")
	}
}
