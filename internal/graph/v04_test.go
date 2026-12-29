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

func TestDiffSetDeltaSameCountSwapAndDevToolOf(t *testing.T) {
	baseDoc := &sbom.Document{
		Format: sbom.InputFormatSPDX,
		Packages: []sbom.Package{
			{SPDXID: "lib", Name: "lib"},
			{SPDXID: "appA", Name: "appA"},
			{SPDXID: "tool", Name: "tool"},
		},
		Relationships: []sbom.Relationship{
			{SpdxElementID: "appA", RelatedSpdxElement: "lib", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "tool", RelatedSpdxElement: "lib", RelationshipType: "DEV_TOOL_OF"},
		},
	}
	headDoc := &sbom.Document{
		Format: sbom.InputFormatSPDX,
		Packages: []sbom.Package{
			{SPDXID: "lib", Name: "lib"},
			{SPDXID: "appB", Name: "appB"},
			{SPDXID: "tool", Name: "tool"},
		},
		Relationships: []sbom.Relationship{
			{SpdxElementID: "appB", RelatedSpdxElement: "lib", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "tool", RelatedSpdxElement: "lib", RelationshipType: "DEV_TOOL_OF"},
		},
	}

	baseRT, err := BuildGraph(baseDoc, DefaultBuildOptions())
	if err != nil {
		t.Fatal(err)
	}
	headRT, err := BuildGraph(headDoc, DefaultBuildOptions())
	if err != nil {
		t.Fatal(err)
	}
	res, err := DiffGraphs(context.Background(), baseRT, headRT, BlastOptions{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Changed) != 1 || res.Changed[0].Key != "lib" {
		t.Fatalf("expected lib in Changed even with equal scalar impact, got %+v", res.Changed)
	}
	if len(res.Changed[0].NewlyImpacted) != 1 || res.Changed[0].NewlyImpacted[0] != "appB" {
		t.Errorf("NewlyImpacted = %v, want [appB]", res.Changed[0].NewlyImpacted)
	}
	if len(res.Changed[0].NoLongerImpacted) != 1 || res.Changed[0].NoLongerImpacted[0] != "appA" {
		t.Errorf("NoLongerImpacted = %v, want [appA]", res.Changed[0].NoLongerImpacted)
	}

	devOpts := DefaultBuildOptions()
	devOpts.Scope = ScopeDev
	devG, err := BuildGraph(baseDoc, devOpts)
	if err != nil {
		t.Fatal(err)
	}
	if devG.Diagnostics.IncludedByType["DEV_TOOL_OF"] != 1 {
		t.Errorf("expected DEV_TOOL_OF included in dev scope, got %v", devG.Diagnostics.IncludedByType)
	}
}
