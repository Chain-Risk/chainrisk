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
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

func assertValidSARIFv210(t *testing.T, raw []byte) {
	t.Helper()
	var doc struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name           string `json:"name"`
					InformationURI string `json:"informationUri"`
					Version        string `json:"version"`
					Rules          []struct {
						ID               string `json:"id"`
						ShortDescription struct {
							Text string `json:"text"`
						} `json:"shortDescription"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if doc.Schema != "https://json.schemastore.org/sarif-2.1.0.json" {
		t.Fatalf("unexpected $schema: %q", doc.Schema)
	}
	if doc.Version != "2.1.0" {
		t.Fatalf("unexpected version: %q", doc.Version)
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("expected 1 run, got %d", len(doc.Runs))
	}
	drv := doc.Runs[0].Tool.Driver
	if drv.Name != "chainrisk" || drv.Version == "" || !strings.HasPrefix(drv.InformationURI, "https://") {
		t.Fatalf("invalid tool.driver metadata: %+v", drv)
	}
	knownRules := make(map[string]bool, len(drv.Rules))
	for _, r := range drv.Rules {
		if r.ID == "" || r.ShortDescription.Text == "" {
			t.Fatalf("rule missing id or shortDescription.text: %+v", r)
		}
		knownRules[r.ID] = true
	}
	validLevels := map[string]bool{"error": true, "warning": true, "note": true, "none": true}
	for i, res := range doc.Runs[0].Results {
		if !knownRules[res.RuleID] {
			t.Fatalf("result[%d] ruleId %q not declared in tool.driver.rules", i, res.RuleID)
		}
		if !validLevels[res.Level] {
			t.Fatalf("result[%d] invalid level %q", i, res.Level)
		}
		if res.Message.Text == "" || strings.Contains(res.Message.Text, "\x1b[") {
			t.Fatalf("result[%d] empty or unsanitized message.text: %q", i, res.Message.Text)
		}
		if len(res.Locations) == 0 || res.Locations[0].PhysicalLocation.ArtifactLocation.URI == "" {
			t.Fatalf("result[%d] missing physicalLocation.artifactLocation.uri", i)
		}
		fp := res.PartialFingerprints["chainrisk/v1"]
		if len(fp) != 32 {
			t.Fatalf("result[%d] expected 32-hex partialFingerprint, got %q", i, fp)
		}
		if _, err := hex.DecodeString(fp); err != nil {
			t.Fatalf("result[%d] partialFingerprint not hex: %q", i, fp)
		}
	}
}

func TestSARIFSchemaValidationAcrossCommands(t *testing.T) {
	baseDoc := &sbom.Document{
		Format:      sbom.InputFormatSPDX,
		SpecVersion: "SPDX-2.3",
		Packages: []sbom.Package{
			{SPDXID: "app", Name: "app", VersionInfo: "1.0.0"},
			{SPDXID: "lib", Name: "lib\x1b[31m", VersionInfo: "1.0.0"},
		},
		Relationships: []sbom.Relationship{
			{SpdxElementID: "app", RelatedSpdxElement: "lib", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "app", RelatedSpdxElement: "missing", RelationshipType: "DEPENDS_ON"},
		},
	}
	headDoc := &sbom.Document{
		Format:      sbom.InputFormatSPDX,
		SpecVersion: "SPDX-2.3",
		Packages: []sbom.Package{
			{SPDXID: "app", Name: "app", VersionInfo: "1.0.0"},
			{SPDXID: "worker", Name: "worker", VersionInfo: "1.0.0"},
			{SPDXID: "lib", Name: "lib", VersionInfo: "1.0.1"},
		},
		Relationships: []sbom.Relationship{
			{SpdxElementID: "app", RelatedSpdxElement: "lib", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "worker", RelatedSpdxElement: "lib", RelationshipType: "DEPENDS_ON"},
		},
	}
	gBase, _ := graph.BuildGraph(baseDoc, graph.DefaultBuildOptions())
	gHead, _ := graph.BuildGraph(headDoc, graph.DefaultBuildOptions())

	inspectRaw, err := InspectSARIF("v0.7.0", "base.spdx.json", gBase.Diagnostics)
	if err != nil {
		t.Fatal(err)
	}
	assertValidSARIFv210(t, inspectRaw)

	blastRes, _ := gHead.BlastRadius(context.Background(), "lib", graph.BlastOptions{})
	blastRaw, err := BlastSARIF("v0.7.0", "head.spdx.json", gHead, blastRes, true)
	if err != nil {
		t.Fatal(err)
	}
	assertValidSARIFv210(t, blastRaw)

	diffRes, _ := graph.DiffGraphs(context.Background(), gBase, gHead, graph.BlastOptions{}, 2)
	diffRaw, err := DiffSARIF("v0.7.0", "head.spdx.json", diffRes)
	if err != nil {
		t.Fatal(err)
	}
	assertValidSARIFv210(t, diffRaw)
}
