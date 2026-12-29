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
	"fmt"
	"testing"

	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

func TestAllDownstreamCountsMatchesBlastRadius(t *testing.T) {
	// Combine a cycle (C1<->C2->C3), a diamond (A->B1,B2->D), an isolated node,
	// and a chain exceeding one 1024-bit chunk to verify multi-chunk accuracy.
	pkgs := []sbom.Package{
		{SPDXID: "A", Name: "A"},
		{SPDXID: "B1", Name: "B1"},
		{SPDXID: "B2", Name: "B2"},
		{SPDXID: "D", Name: "D"},
		{SPDXID: "C1", Name: "C1"},
		{SPDXID: "C2", Name: "C2"},
		{SPDXID: "C3", Name: "C3"},
		{SPDXID: "ISO", Name: "ISO"},
	}
	rels := []sbom.Relationship{
		{SpdxElementID: "A", RelatedSpdxElement: "B1", RelationshipType: "DEPENDS_ON"},
		{SpdxElementID: "A", RelatedSpdxElement: "B2", RelationshipType: "DEPENDS_ON"},
		{SpdxElementID: "B1", RelatedSpdxElement: "D", RelationshipType: "DEPENDS_ON"},
		{SpdxElementID: "B2", RelatedSpdxElement: "D", RelationshipType: "DEPENDS_ON"},
		{SpdxElementID: "C1", RelatedSpdxElement: "C2", RelationshipType: "DEPENDS_ON"},
		{SpdxElementID: "C2", RelatedSpdxElement: "C1", RelationshipType: "DEPENDS_ON"},
		{SpdxElementID: "C2", RelatedSpdxElement: "C3", RelationshipType: "DEPENDS_ON"},
	}
	const chainLen = 1100
	for i := 0; i < chainLen; i++ {
		id := fmt.Sprintf("N%04d", i)
		pkgs = append(pkgs, sbom.Package{SPDXID: id, Name: id})
		if i > 0 {
			prev := fmt.Sprintf("N%04d", i-1)
			rels = append(rels, sbom.Relationship{
				SpdxElementID:      prev,
				RelatedSpdxElement: id,
				RelationshipType:   "DEPENDS_ON",
			})
		}
	}
	g, err := BuildGraph(&sbom.Document{Packages: pkgs, Relationships: rels}, DefaultBuildOptions())
	if err != nil {
		t.Fatal(err)
	}
	fast, err := g.allDownstreamCounts(context.Background(), BlastOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Verify every key node and sampled chain nodes match exact BFS counts.
	checkIDs := []string{"A", "B1", "B2", "D", "C1", "C2", "C3", "ISO", "N0000", "N0050", "N0512", "N1023", "N1024", "N1099"}
	for _, id := range checkIDs {
		d, tr, tot, err := g.DownstreamCounts(context.Background(), id, BlastOptions{})
		if err != nil {
			t.Fatal(err)
		}
		got := fast[id]
		if got.direct != d || got.transitive != tr || got.total != tot {
			t.Errorf("node %s: allDownstreamCounts=%+v, DownstreamCounts=(%d,%d,%d)", id, got, d, tr, tot)
		}
	}
}

func TestRealWorldCorpusFixtures(t *testing.T) {
	cases := []struct {
		path            string
		wantFmt         sbom.InputFormat
		includeContains bool
		minPkgs         int
	}{
		{"../../testdata/realworld/syft-spdx-2.3.json", sbom.InputFormatSPDX, true, 4},
		{"../../testdata/realworld/trivy-cdx-1.5.json", sbom.InputFormatCycloneDX, false, 5},
	}
	for _, tc := range cases {
		doc, err := sbom.ParseDocumentFile(tc.path, sbom.DefaultParseOptions())
		if err != nil {
			t.Fatalf("%s parse failed: %v", tc.path, err)
		}
		if doc.Format != tc.wantFmt {
			t.Errorf("%s format = %q, want %q", tc.path, doc.Format, tc.wantFmt)
		}
		opts := DefaultBuildOptions()
		opts.IncludeContains = tc.includeContains
		g, err := BuildGraph(doc, opts)
		if err != nil {
			t.Fatalf("%s BuildGraph failed: %v", tc.path, err)
		}
		if g.Diagnostics.PackageCount < tc.minPkgs {
			t.Errorf("%s pkgCount = %d, want >= %d", tc.path, g.Diagnostics.PackageCount, tc.minPkgs)
		}
		if _, err := g.Chokepoints(context.Background(), 5, BlastOptions{}); err != nil {
			t.Fatalf("%s Chokepoints failed: %v", tc.path, err)
		}
	}
}

func BenchmarkDiamondChokepoints(b *testing.B) {
	const (
		layers = 50
		width  = 20
	)
	pkgs := make([]sbom.Package, 0, layers*width+1)
	rels := make([]sbom.Relationship, 0, layers*width*2)
	pkgs = append(pkgs, sbom.Package{SPDXID: "root", Name: "root"})
	prev := []string{"root"}
	for l := 0; l < layers; l++ {
		cur := make([]string, width)
		for w := 0; w < width; w++ {
			id := fmt.Sprintf("n-%d-%d", l, w)
			cur[w] = id
			pkgs = append(pkgs, sbom.Package{SPDXID: id, Name: id})
			p1 := prev[w%len(prev)]
			rels = append(rels, sbom.Relationship{SpdxElementID: id, RelatedSpdxElement: p1, RelationshipType: "DEPENDS_ON"})
			if len(prev) > 1 {
				p2 := prev[(w+1)%len(prev)]
				if p2 != p1 {
					rels = append(rels, sbom.Relationship{SpdxElementID: id, RelatedSpdxElement: p2, RelationshipType: "DEPENDS_ON"})
				}
			}
		}
		prev = cur
	}
	g, err := BuildGraph(&sbom.Document{Packages: pkgs, Relationships: rels}, DefaultBuildOptions())
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := g.Chokepoints(context.Background(), 10, BlastOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}
