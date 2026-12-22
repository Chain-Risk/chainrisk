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

func TestChokepointsAndDiffGraphs(t *testing.T) {
	baseDoc := &sbom.Document{
		Packages: []sbom.Package{
			{SPDXID: "base-a", Name: "zlib", VersionInfo: "1.3.1"},
			{SPDXID: "base-b", Name: "app", VersionInfo: "1.0.0"},
		},
		Relationships: []sbom.Relationship{
			{SpdxElementID: "base-b", RelatedSpdxElement: "base-a", RelationshipType: "DEPENDS_ON"},
		},
	}
	headDoc := &sbom.Document{
		Packages: []sbom.Package{
			{SPDXID: "head-a", Name: "zlib", VersionInfo: "1.3.1"},
			{SPDXID: "head-b", Name: "app", VersionInfo: "1.0.0"},
			{SPDXID: "head-c", Name: "svc", VersionInfo: "1.0.0"},
			{SPDXID: "head-d", Name: "newcore", VersionInfo: "1.0.0"},
		},
		Relationships: []sbom.Relationship{
			{SpdxElementID: "head-b", RelatedSpdxElement: "head-a", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "head-c", RelatedSpdxElement: "head-b", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "head-c", RelatedSpdxElement: "head-d", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "head-b", RelatedSpdxElement: "head-d", RelationshipType: "DEPENDS_ON"},
		},
	}

	bg, err := BuildGraph(baseDoc, DefaultBuildOptions())
	if err != nil {
		t.Fatal(err)
	}
	hg, err := BuildGraph(headDoc, DefaultBuildOptions())
	if err != nil {
		t.Fatal(err)
	}

	cps, err := hg.Chokepoints(context.Background(), 2, BlastOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cps) != 2 || cps[0].TotalDownstream != 2 {
		t.Fatalf("unexpected chokepoints: %+v", cps)
	}

	diff, err := DiffGraphs(context.Background(), bg, hg, BlastOptions{}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.Added) != 2 || len(diff.Removed) != 0 || len(diff.Changed) != 2 {
		t.Fatalf("unexpected diff counts: added=%d removed=%d changed=%d", len(diff.Added), len(diff.Removed), len(diff.Changed))
	}
	if len(diff.NewHighImpact) != 2 { // zlib (1->2) and newcore (0->2)
		t.Fatalf("expected 2 new high-impact packages, got %+v", diff.NewHighImpact)
	}
}
