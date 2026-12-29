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

func TestStripPURLVersion(t *testing.T) {
	cases := map[string]string{
		"pkg:npm/lodash@4.17.20":                        "pkg:npm/lodash",
		"pkg:npm/%40babel/core@7.24.0?arch=x64#subpath": "pkg:npm/%40babel/core",
		"pkg:npm/@babel/core@7.24.0":                    "pkg:npm/@babel/core",
		"pkg:npm/@babel/core":                           "pkg:npm/@babel/core",
		"pkg:maven/org.apache/log4j@2.17.1":             "pkg:maven/org.apache/log4j",
	}
	for in, want := range cases {
		if got := StripPURLVersion(in); got != want {
			t.Errorf("StripPURLVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDiffVersionBumpNoFalseHighImpact(t *testing.T) {
	makeDoc := func(ver string) *sbom.Document {
		return &sbom.Document{
			Format:      sbom.InputFormatCycloneDX,
			SpecVersion: "1.6",
			RootIDs:     []string{"app"},
			Packages: []sbom.Package{
				{SPDXID: "app", Name: "app", VersionInfo: "1.0.0"},
				{SPDXID: "mid", Name: "mid", VersionInfo: "1.0.0"},
				{
					SPDXID:      "lodash",
					Name:        "lodash",
					VersionInfo: ver,
					ExternalRefs: []sbom.ExternalRef{{
						ReferenceType:    "purl",
						ReferenceLocator: "pkg:npm/lodash@" + ver,
					}},
				},
			},
			Relationships: []sbom.Relationship{
				{SpdxElementID: "app", RelatedSpdxElement: "mid", RelationshipType: "DEPENDS_ON"},
				{SpdxElementID: "mid", RelatedSpdxElement: "lodash", RelationshipType: "DEPENDS_ON"},
			},
		}
	}
	base, err := BuildGraph(makeDoc("4.17.20"), DefaultBuildOptions())
	if err != nil {
		t.Fatal(err)
	}
	head, err := BuildGraph(makeDoc("4.17.21"), DefaultBuildOptions())
	if err != nil {
		t.Fatal(err)
	}
	res, err := DiffGraphs(context.Background(), base, head, BlastOptions{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Added) != 0 || len(res.Removed) != 0 {
		t.Fatalf("expected version bump as changed, got added=%d removed=%d", len(res.Added), len(res.Removed))
	}
	if len(res.Changed) != 1 || res.Changed[0].OldVersion != "4.17.20" || res.Changed[0].NewVersion != "4.17.21" {
		t.Fatalf("unexpected changed entries: %+v", res.Changed)
	}
	if len(res.NewHighImpact) != 0 {
		t.Fatalf("expected 0 NewHighImpact on patch bump with same impact, got %+v", res.NewHighImpact)
	}
}

func TestDeclaredRootsAndIncludeContains(t *testing.T) {
	doc := &sbom.Document{
		Format:  sbom.InputFormatCycloneDX,
		RootIDs: []string{"app"},
		Packages: []sbom.Package{
			{SPDXID: "app", Group: "acme", Name: "app"},
			{SPDXID: "child", Name: "child"},
			{SPDXID: "orphan", Name: "orphan"},
		},
		Relationships: []sbom.Relationship{
			{SpdxElementID: "app", RelatedSpdxElement: "child", RelationshipType: "CONTAINS"},
		},
	}
	gNoContains, err := BuildGraph(doc, DefaultBuildOptions())
	if err != nil {
		t.Fatal(err)
	}
	if len(gNoContains.Diagnostics.DeclaredRootIDs) != 1 || gNoContains.Diagnostics.RootIDs[0] != "app" {
		t.Fatalf("expected declared root [app], got declared=%v roots=%v", gNoContains.Diagnostics.DeclaredRootIDs, gNoContains.Diagnostics.RootIDs)
	}
	if len(gNoContains.Adjacency["app"]) != 0 {
		t.Fatalf("expected CONTAINS excluded by default")
	}

	opts := DefaultBuildOptions()
	opts.IncludeContains = true
	gWithContains, err := BuildGraph(doc, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(gWithContains.Adjacency["app"]) != 1 {
		t.Fatalf("expected CONTAINS included when IncludeContains=true")
	}
	d, tr, tot, err := gWithContains.DownstreamCounts(context.Background(), "child", BlastOptions{})
	if err != nil || d != 1 || tr != 0 || tot != 1 {
		t.Fatalf("DownstreamCounts = (%d,%d,%d,%v), want (1,0,1,nil)", d, tr, tot, err)
	}
}
