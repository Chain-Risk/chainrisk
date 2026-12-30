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

func TestCopyleftAndEPSSKEVScoring(t *testing.T) {
	for _, tc := range []struct {
		expr string
		want bool
	}{
		{"MIT", false},
		{"Apache-2.0", false},
		{"BSD-3-Clause", false},
		{"GPL-3.0-only", true},
		{"AGPL-3.0-or-later", true},
		{"MIT OR LGPL-2.1-only", true},
		{"MPL-2.0", true},
		{"SSPL-1.0", true},
		{"", false},
	} {
		if got := IsCopyleftLicense(tc.expr); got != tc.want {
			t.Fatalf("IsCopyleftLicense(%q) = %v, want %v", tc.expr, got, tc.want)
		}
	}

	doc := &sbom.Document{
		Format:      sbom.InputFormatSPDX,
		SpecVersion: "SPDX-2.3",
		Packages: []sbom.Package{
			{SPDXID: "app", Name: "app", VersionInfo: "1.0.0", Licenses: []string{"Apache-2.0"}},
			{SPDXID: "lib", Name: "lib", VersionInfo: "1.0.0", Licenses: []string{"GPL-3.0-only"}},
		},
		Relationships: []sbom.Relationship{
			{SpdxElementID: "app", RelatedSpdxElement: "lib", RelationshipType: "DEPENDS_ON"},
		},
	}
	g, err := BuildGraph(doc, DefaultBuildOptions())
	if err != nil {
		t.Fatal(err)
	}
	m, err := g.ComputeMetrics(context.Background(), 5, BlastOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if m.LicenseCoveragePct != 100 || m.CopyleftCount != 1 || len(m.Licenses) != 2 {
		t.Fatalf("unexpected license metrics: cov=%.1f copyleft=%d lics=%+v", m.LicenseCoveragePct, m.CopyleftCount, m.Licenses)
	}

	res, err := g.BlastRadius(context.Background(), "lib", BlastOptions{})
	if err != nil {
		t.Fatal(err)
	}
	plain := g.ComputeRiskScore(res, ScoreInput{MaxSeverity: "HIGH", VulnCount: 1})
	boosted := g.ComputeRiskScore(res, ScoreInput{MaxSeverity: "HIGH", VulnCount: 1, MaxEPSS: 0.9, InKEV: true})
	if boosted.Score <= plain.Score || boosted.ExploitBoost <= 1.0 || !boosted.InKEV {
		t.Fatalf("expected EPSS+KEV boost: plain=%.1f boosted=%.1f (boost=%.2f)", plain.Score, boosted.Score, boosted.ExploitBoost)
	}
	vex := g.ComputeRiskScore(res, ScoreInput{SuppressedByVEX: true, MaxEPSS: 0.9, InKEV: true})
	if vex.Score != 0 {
		t.Fatalf("expected VEX suppression to zero score even with KEV/EPSS, got %.1f", vex.Score)
	}
}
