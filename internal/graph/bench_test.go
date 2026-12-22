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

func BenchmarkDiamondBlast(b *testing.B) {
	const (
		layers = 100
		width  = 60 // 6,000 layered diamond nodes + 1 root = 6,001 nodes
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
			// Connect each node to 2 predecessors to create dense diamond paths.
			p1 := prev[w%len(prev)]
			rels = append(rels, sbom.Relationship{
				SpdxElementID: id, RelatedSpdxElement: p1, RelationshipType: "DEPENDS_ON",
			})
			if len(prev) > 1 {
				p2 := prev[(w+1)%len(prev)]
				if p2 != p1 {
					rels = append(rels, sbom.Relationship{
						SpdxElementID: id, RelatedSpdxElement: p2, RelationshipType: "DEPENDS_ON",
					})
				}
			}
		}
		prev = cur
	}

	g, err := BuildGraph(&sbom.Document{
		Format:        sbom.InputFormatSPDX,
		SpecVersion:   "SPDX-2.3",
		Packages:      pkgs,
		Relationships: rels,
	}, BuildOptions{Scope: ScopeRuntime, MaxNodes: 10_000, MaxEdges: 25_000})
	if err != nil {
		b.Fatalf("BuildGraph: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := g.BlastRadius(context.Background(), "root", BlastOptions{MaxNodes: 10_000})
		if err != nil {
			b.Fatalf("BlastRadius: %v", err)
		}
		if res.TotalDownstream != layers*width {
			b.Fatalf("got %d downstream, want %d", res.TotalDownstream, layers*width)
		}
	}
}
