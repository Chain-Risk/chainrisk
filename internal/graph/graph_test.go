/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/
package graph

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

func TestBuildGraphRelationshipScopingAndDiagnostics(t *testing.T) {
	doc := &sbom.Document{
		Format:      sbom.InputFormatSPDX,
		SpecVersion: "SPDX-2.3",
		Packages: []sbom.Package{
			{SPDXID: "SPDXRef-app", Name: "app", VersionInfo: "1.0.0", ExternalRefs: []sbom.ExternalRef{{ReferenceType: "purl", ReferenceLocator: "pkg:golang/example/app@1.0.0"}}},
			{SPDXID: "SPDXRef-lib", Name: "lib", VersionInfo: "2.0.0", ExternalRefs: []sbom.ExternalRef{{ReferenceType: "purl", ReferenceLocator: "pkg:golang/example/lib@2.0.0"}}},
			{SPDXID: "SPDXRef-dev", Name: "devtool"},
			{SPDXID: "SPDXRef-opt", Name: "optlib"},
			{SPDXID: "SPDXRef-bld", Name: "builder"},
			{SPDXID: "SPDXRef-lnk", Name: "linked"},
			{SPDXID: "SPDXRef-orphan", Name: "orphan"},
		},
		Relationships: []sbom.Relationship{
			{SpdxElementID: "SPDXRef-app", RelatedSpdxElement: "SPDXRef-lib", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "SPDXRef-app", RelatedSpdxElement: "SPDXRef-lib", RelationshipType: "DEPENDS_ON"},    // duplicate
			{SpdxElementID: "SPDXRef-lib", RelatedSpdxElement: "SPDXRef-app", RelationshipType: "DEPENDENCY_OF"}, // same edge inverted
			{SpdxElementID: "SPDXRef-lib", RelatedSpdxElement: "SPDXRef-lnk", RelationshipType: "STATIC_LINK"},
			{SpdxElementID: "SPDXRef-app", RelatedSpdxElement: "SPDXRef-dev", RelationshipType: "DEV_DEPENDENCY_OF"},
			{SpdxElementID: "SPDXRef-app", RelatedSpdxElement: "SPDXRef-opt", RelationshipType: "OPTIONAL_DEPENDENCY_OF"},
			{SpdxElementID: "SPDXRef-app", RelatedSpdxElement: "SPDXRef-bld", RelationshipType: "BUILD_TOOL_OF"},
			{SpdxElementID: "SPDXRef-app", RelatedSpdxElement: "SPDXRef-app", RelationshipType: "DEPENDS_ON"}, // self-edge
			{SpdxElementID: "SPDXRef-app", RelatedSpdxElement: "NOASSERTION", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "SPDXRef-app", RelatedSpdxElement: "NONE", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "SPDXRef-app", RelatedSpdxElement: "DocumentRef-ext:SPDXRef-x", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "SPDXRef-app", RelatedSpdxElement: "SPDXRef-missing", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "SPDXRef-doc", RelatedSpdxElement: "SPDXRef-app", RelationshipType: "DESCRIBES"},
			{SpdxElementID: "SPDXRef-app", RelatedSpdxElement: "SPDXRef-lib", RelationshipType: "CONTAINS"},
		},
	}

	gRuntime, err := BuildGraph(doc, BuildOptions{Scope: ScopeRuntime})
	if err != nil {
		t.Fatalf("BuildGraph runtime: %v", err)
	}
	d := gRuntime.Diagnostics
	if d.PackageCount != 7 || d.WithPURL != 2 {
		t.Errorf("unexpected counts: pkg=%d purl=%d", d.PackageCount, d.WithPURL)
	}
	if d.LinkEdges != 1 {
		t.Errorf("LinkEdges = %d, want 1", d.LinkEdges)
	}
	if d.SelfEdges != 1 {
		t.Errorf("SelfEdges = %d, want 1", d.SelfEdges)
	}
	if d.DuplicateEdges != 2 {
		t.Errorf("DuplicateEdges = %d, want 2", d.DuplicateEdges)
	}
	if d.DanglingRefs != 4 || d.DanglingNoAssertion != 1 || d.DanglingNone != 1 || d.DanglingExternal != 1 || d.DanglingUnknown != 1 {
		t.Errorf("unexpected dangling breakdown: %+v", d)
	}
	if d.SkippedByType["DESCRIBES"] != 1 || d.SkippedByType["CONTAINS"] != 1 || d.SkippedByType["DEV_DEPENDENCY_OF"] != 1 {
		t.Errorf("unexpected skipped map: %+v", d.SkippedByType)
	}
	if len(gRuntime.Adjacency["SPDXRef-app"]) != 1 || gRuntime.Adjacency["SPDXRef-app"][0] != "SPDXRef-lib" {
		t.Errorf("unexpected runtime adj for app: %v", gRuntime.Adjacency["SPDXRef-app"])
	}

	// Dev scope includes DEV_DEPENDENCY_OF.
	gDev, err := BuildGraph(doc, BuildOptions{Scope: ScopeDev})
	if err != nil {
		t.Fatal(err)
	}
	if len(gDev.Reverse["SPDXRef-dev"]) != 1 {
		t.Errorf("dev scope should include DEV_DEPENDENCY_OF, got %v", gDev.Reverse["SPDXRef-dev"])
	}

	// Build scope includes BUILD_TOOL_OF.
	gBuild, err := BuildGraph(doc, BuildOptions{Scope: ScopeBuild})
	if err != nil {
		t.Fatal(err)
	}
	if len(gBuild.Reverse["SPDXRef-bld"]) != 1 {
		t.Errorf("build scope should include BUILD_TOOL_OF, got %v", gBuild.Reverse["SPDXRef-bld"])
	}

	// All scope includes OPTIONAL_DEPENDENCY_OF too.
	gAll, err := BuildGraph(doc, BuildOptions{Scope: ScopeAll})
	if err != nil {
		t.Fatal(err)
	}
	if len(gAll.Reverse["SPDXRef-opt"]) != 1 || len(gAll.Reverse["SPDXRef-dev"]) != 1 || len(gAll.Reverse["SPDXRef-bld"]) != 1 {
		t.Errorf("all scope missing edges: opt=%v dev=%v bld=%v", gAll.Reverse["SPDXRef-opt"], gAll.Reverse["SPDXRef-dev"], gAll.Reverse["SPDXRef-bld"])
	}
}

func TestBuildGraphCollisionsDuplicatesAndLimits(t *testing.T) {
	// Colliding names with distinct SPDXIDs must NOT merge.
	doc := &sbom.Document{
		Packages: []sbom.Package{
			{SPDXID: "SPDXRef-lodash-1", Name: "lodash", VersionInfo: "4.17.20"},
			{SPDXID: "SPDXRef-lodash-2", Name: "lodash", VersionInfo: "4.17.21"},
			{SPDXID: "SPDXRef-app", Name: "app"},
		},
		Relationships: []sbom.Relationship{
			{SpdxElementID: "SPDXRef-app", RelatedSpdxElement: "SPDXRef-lodash-1", RelationshipType: "DEPENDS_ON"},
		},
	}
	g, err := BuildGraph(doc, DefaultBuildOptions())
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Packages) != 3 {
		t.Fatalf("colliding names merged: got %d packages", len(g.Packages))
	}
	if len(g.Reverse["SPDXRef-lodash-1"]) != 1 || len(g.Reverse["SPDXRef-lodash-2"]) != 0 {
		t.Errorf("edges leaked across colliding names: l1=%v l2=%v", g.Reverse["SPDXRef-lodash-1"], g.Reverse["SPDXRef-lodash-2"])
	}

	// Duplicate SPDXID errors.
	_, err = BuildGraph(&sbom.Document{
		Packages: []sbom.Package{{SPDXID: "dup", Name: "a"}, {SPDXID: "dup", Name: "b"}},
	}, DefaultBuildOptions())
	if err == nil {
		t.Error("expected error for duplicate SPDXID")
	}

	// Nil SBOM errors.
	if _, err := BuildGraph(nil, DefaultBuildOptions()); err == nil {
		t.Error("expected error for nil SBOM")
	}

	// MaxNodes / MaxEdges limits return ErrLimitExceeded.
	if _, err := BuildGraph(doc, BuildOptions{MaxNodes: 2}); !errors.Is(err, ErrLimitExceeded) {
		t.Errorf("expected ErrLimitExceeded for MaxNodes, got %v", err)
	}
	if _, err := BuildGraph(&sbom.Document{
		Packages: []sbom.Package{{SPDXID: "a", Name: "a"}, {SPDXID: "b", Name: "b"}, {SPDXID: "c", Name: "c"}},
		Relationships: []sbom.Relationship{
			{SpdxElementID: "a", RelatedSpdxElement: "b", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "b", RelatedSpdxElement: "c", RelationshipType: "DEPENDS_ON"},
		},
	}, BuildOptions{MaxEdges: 1}); !errors.Is(err, ErrLimitExceeded) {
		t.Errorf("expected ErrLimitExceeded for MaxEdges, got %v", err)
	}
}

func TestResolveTarget(t *testing.T) {
	doc := &sbom.Document{
		Packages: []sbom.Package{
			{SPDXID: "SPDXRef-z1", Name: "zlib", VersionInfo: "1.2.13", ExternalRefs: []sbom.ExternalRef{{ReferenceType: "purl", ReferenceLocator: "pkg:generic/zlib@1.2.13"}}},
			{SPDXID: "SPDXRef-z2", Name: "zlib", VersionInfo: "1.3.1", ExternalRefs: []sbom.ExternalRef{{ReferenceType: "purl", ReferenceLocator: "pkg:generic/zlib@1.3.1"}}},
			{SPDXID: "SPDXRef-grpc", Name: "grpc", VersionInfo: "1.60.0"},
		},
	}
	g, err := BuildGraph(doc, DefaultBuildOptions())
	if err != nil {
		t.Fatal(err)
	}

	// Priority: SPDXID -> PURL -> name@version -> unique name
	for _, tc := range []struct {
		target string
		want   string
	}{
		{"SPDXRef-z1", "SPDXRef-z1"},
		{"pkg:generic/zlib@1.3.1", "SPDXRef-z2"},
		{"zlib@1.2.13", "SPDXRef-z1"},
		{"grpc", "SPDXRef-grpc"},
	} {
		got, resolveErr := g.ResolveTarget(tc.target)
		if resolveErr != nil || got != tc.want {
			t.Errorf("ResolveTarget(%q) = (%q, %v), want %q", tc.target, got, resolveErr, tc.want)
		}
	}

	// Ambiguous name returns AmbiguousTargetError listing candidates.
	var amb *AmbiguousTargetError
	_, err = g.ResolveTarget("zlib")
	if !errors.As(err, &amb) || len(amb.Candidates) != 2 {
		t.Errorf("expected AmbiguousTargetError with 2 candidates, got %v", err)
	}

	// Missing target returns TargetNotFoundError with suggestions.
	var nf *TargetNotFoundError
	_, err = g.ResolveTarget("grpcc")
	if !errors.As(err, &nf) || len(nf.Suggestions) == 0 || nf.Suggestions[0] != "grpc" {
		t.Errorf("expected TargetNotFoundError suggesting grpc, got %v", err)
	}
}

func TestBlastRadiusCyclesDepthLimitsAndWriteTo(t *testing.T) {
	doc := &sbom.Document{
		Packages: []sbom.Package{
			{SPDXID: "a", Name: "a"},
			{SPDXID: "b", Name: "b"},
			{SPDXID: "c", Name: "c"},
			{SPDXID: "d", Name: "d"},
		},
		Relationships: []sbom.Relationship{
			{SpdxElementID: "b", RelatedSpdxElement: "a", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "c", RelatedSpdxElement: "b", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "d", RelatedSpdxElement: "c", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "a", RelatedSpdxElement: "d", RelationshipType: "DEPENDS_ON"}, // cycle
		},
	}
	g, err := BuildGraph(doc, DefaultBuildOptions())
	if err != nil {
		t.Fatal(err)
	}
	if g.Diagnostics.CycleCount != 1 {
		t.Errorf("CycleCount = %d, want 1", g.Diagnostics.CycleCount)
	}

	res, err := g.BlastRadius(context.Background(), "a", BlastOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.DirectCount != 1 || res.TransitiveCount != 2 || res.TotalDownstream != 3 {
		t.Errorf("unexpected counts: %+v", res)
	}
	if strings.Join(res.Impacted[2].ShortestPath, "->") != "a->b->c->d" {
		t.Errorf("unexpected shortest path: %v", res.Impacted[2].ShortestPath)
	}

	// MaxDepth=1 keeps only direct dependents.
	resD1, err := g.BlastRadius(context.Background(), "a", BlastOptions{MaxDepth: 1})
	if err != nil || resD1.TotalDownstream != 1 || resD1.Impacted[0].SPDXID != "b" {
		t.Errorf("MaxDepth=1 failed: res=%+v err=%v", resD1, err)
	}

	// MaxNodes limit returns ErrLimitExceeded.
	if _, err := g.BlastRadius(context.Background(), "a", BlastOptions{MaxNodes: 2}); !errors.Is(err, ErrLimitExceeded) {
		t.Errorf("expected ErrLimitExceeded for MaxNodes, got %v", err)
	}

	// Timeout returns ErrLimitExceeded.
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if _, err := g.BlastRadius(ctx, "a", BlastOptions{}); !errors.Is(err, ErrLimitExceeded) {
		t.Errorf("expected ErrLimitExceeded on expired deadline, got %v", err)
	}

	// Nil receiver safe.
	var nilGraph *Graph
	if _, err := nilGraph.BlastRadius(context.Background(), "a", BlastOptions{}); err == nil {
		t.Error("expected error on nil graph")
	}
	var buf bytes.Buffer
	g.WriteTo(&buf)
	if !strings.Contains(buf.String(), "a (a) → d (d)") {
		t.Errorf("unexpected WriteTo output: %q", buf.String())
	}
}
