/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package format

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

func TestDiffSARIFEmitsChangesWithoutThreshold(t *testing.T) {
	res := &graph.DiffResult{
		Added: []graph.DiffEntry{
			{Key: "pkg:npm/left-pad", Name: "left-pad", NewImpact: 2, Change: "added"},
		},
		Changed: []graph.DiffEntry{
			{Key: "pkg:npm/lodash", Name: "lodash", OldVersion: "4.17.20", NewVersion: "4.17.21", OldImpact: 5, NewImpact: 5, Change: "changed"},
		},
	}
	raw, err := DiffSARIF("0.2.0", "head.cdx.json", res)
	if err != nil {
		t.Fatalf("DiffSARIF failed: %v", err)
	}
	var log sarifLog
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if len(log.Runs) != 1 || len(log.Runs[0].Results) != 2 {
		t.Fatalf("expected 2 SARIF results, got %d", len(log.Runs[0].Results))
	}
	for _, r := range log.Runs[0].Results {
		if r.PartialFingerprints["chainrisk/v1"] == "" {
			t.Errorf("missing partialFingerprints on result %+v", r)
		}
	}
}

func TestMarkdownAndDOTEscaping(t *testing.T) {
	doc := &sbom.Document{
		Format: sbom.InputFormatSPDX,
		Packages: []sbom.Package{
			{SPDXID: "a\"b", Name: "pkg|name`x"},
			{SPDXID: "c", Name: "dep"},
		},
		Relationships: []sbom.Relationship{
			{SpdxElementID: "a\"b", RelatedSpdxElement: "c", RelationshipType: "DEPENDS_ON"},
		},
	}
	g, err := graph.BuildGraph(doc, graph.DefaultBuildOptions())
	if err != nil {
		t.Fatal(err)
	}
	dot := GraphDOT(g, 10)
	if !strings.Contains(dot, `a\"b`) {
		t.Errorf("expected escaped quote in DOT output: %s", dot)
	}
	md := ChokepointsMarkdown(g, graph.ScopeRuntime, []graph.Chokepoint{{SPDXID: "c", Name: "dep", TotalDownstream: 1, DirectCount: 1}})
	if !strings.Contains(md, "### ChainRisk Top Chokepoints") {
		t.Errorf("unexpected markdown output: %s", md)
	}
	mdDiff := DiffMarkdown(&graph.DiffResult{
		Added: []graph.DiffEntry{{Key: "k", NewVersion: "1.0", NewImpact: 1}},
	}, true)
	if !strings.Contains(mdDiff, "(FAIL)") {
		t.Errorf("expected FAIL status in DiffMarkdown: %s", mdDiff)
	}
}
