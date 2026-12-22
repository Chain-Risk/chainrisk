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
	"encoding/json"
	"strings"
	"testing"

	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

func TestParseFormatAndHostileJSONRoundTrip(t *testing.T) {
	for _, s := range []string{"", "text", "json", "sarif", "mermaid"} {
		if _, err := ParseFormat(s); err != nil {
			t.Errorf("ParseFormat(%q) unexpected error: %v", s, err)
		}
	}
	if _, err := ParseFormat("xml"); err == nil {
		t.Error("expected error for unsupported format")
	}

	hostile := "pkg\"<script>alert(1)</script>\x1b[31m\r\n%%{init:{}}%%"
	raw, err := MarshalJSON(map[string]string{"name": hostile, "schemaVersion": SchemaVersion})
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]string
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["name"] != hostile {
		t.Errorf("JSON did not preserve raw value: got %q, want %q", decoded["name"], hostile)
	}
}

func TestSARIFRequiredFieldsAndSanitization(t *testing.T) {
	doc := &sbom.Document{
		Packages: []sbom.Package{
			{SPDXID: "a", Name: "evil\x1b[31m\r\n"},
			{SPDXID: "b", Name: "app"},
		},
		Relationships: []sbom.Relationship{
			{SpdxElementID: "b", RelatedSpdxElement: "a", RelationshipType: "DEPENDS_ON"},
		},
	}
	g, err := graph.BuildGraph(doc, graph.DefaultBuildOptions())
	if err != nil {
		t.Fatal(err)
	}
	res, err := g.BlastRadius(context.Background(), "a", graph.BlastOptions{})
	if err != nil {
		t.Fatal(err)
	}
	data, err := BlastSARIF("v0.1.0", "sbom\x1b[31m.json", g, res, true)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["version"] != "2.1.0" || parsed["$schema"] == "" {
		t.Fatalf("missing SARIF version/$schema: %v", parsed)
	}
	runs := parsed["runs"].([]any)
	run0 := runs[0].(map[string]any)
	results := run0["results"].([]any)
	r0 := results[0].(map[string]any)
	if r0["ruleId"] != "CR002" || r0["level"] != "error" {
		t.Errorf("unexpected ruleId/level: %v", r0)
	}
	msg := r0["message"].(map[string]any)["text"].(string)
	if strings.Contains(msg, "\x1b") || strings.Contains(msg, "\r") || strings.Contains(msg, "\n") {
		t.Errorf("SARIF message not sanitized: %q", msg)
	}

	// Verify other SARIF builders emit valid JSON too.
	if _, err := InspectSARIF("dev", "-", g.Diagnostics); err != nil {
		t.Errorf("InspectSARIF: %v", err)
	}
	cps, _ := g.Chokepoints(context.Background(), 5, graph.BlastOptions{})
	if _, err := ChokepointsSARIF("dev", "a.json", g, cps); err != nil {
		t.Errorf("ChokepointsSARIF: %v", err)
	}
	diff, _ := graph.DiffGraphs(context.Background(), g, g, graph.BlastOptions{}, 1)
	if _, err := DiffSARIF("dev", "a.json", diff); err != nil {
		t.Errorf("DiffSARIF: %v", err)
	}
}

func TestMermaidEscapingAndTruncation(t *testing.T) {
	evil := `a"]<script>x</script>` + "`" + `;%%{init:{"theme":"dark"}}%%|end` + "\x1b[31m\r\n"
	esc := EscapeMermaid(evil)
	for _, bad := range []string{`"]`, `<script>`, "`", "%%{", "|", "\x1b", "\r", "\n"} {
		if strings.Contains(esc, bad) {
			t.Errorf("EscapeMermaid leaked %q in %q", bad, esc)
		}
	}
	if !strings.Contains(esc, "&#59;") || !strings.Contains(esc, "% %") {
		t.Errorf("EscapeMermaid did not escape ; and %%%%: %q", esc)
	}

	doc := &sbom.Document{
		Packages: []sbom.Package{
			{SPDXID: "n1", Name: evil},
			{SPDXID: "n2", Name: "b"},
			{SPDXID: "n3", Name: "c"},
		},
		Relationships: []sbom.Relationship{
			{SpdxElementID: "n2", RelatedSpdxElement: "n1", RelationshipType: "DEPENDS_ON"},
			{SpdxElementID: "n3", RelatedSpdxElement: "n2", RelationshipType: "DEPENDS_ON"},
		},
	}
	g, err := graph.BuildGraph(doc, graph.DefaultBuildOptions())
	if err != nil {
		t.Fatal(err)
	}
	m := GraphMermaid(g, 2)
	if !strings.Contains(m, "Truncated: showing 2 of 3 nodes") {
		t.Errorf("expected truncation notice, got:\n%s", m)
	}
	if strings.Contains(m, "%%{init") || strings.Contains(m, "<script>") {
		t.Errorf("mermaid output leaked injection payload:\n%s", m)
	}

	res, _ := g.BlastRadius(context.Background(), "n1", graph.BlastOptions{})
	if bm := BlastMermaid(g, res, 2); !strings.Contains(bm, "Truncated: showing 2 of 3 nodes") {
		t.Errorf("expected blast mermaid truncation:\n%s", bm)
	}
	cps, _ := g.Chokepoints(context.Background(), 0, graph.BlastOptions{})
	if cm := ChokepointsMermaid(g, cps, 2); !strings.Contains(cm, "Truncated: showing 2 of 3 nodes") {
		t.Errorf("expected chokepoints mermaid truncation:\n%s", cm)
	}
	diff := &graph.DiffResult{
		Added:   []graph.DiffEntry{{Change: "added", Key: "a", OldImpact: 0, NewImpact: 1}},
		Changed: []graph.DiffEntry{{Change: "changed", Key: "b", OldImpact: 1, NewImpact: 2}},
		Removed: []graph.DiffEntry{{Change: "removed", Key: "c", OldImpact: 1, NewImpact: 0}},
	}
	if dm := DiffMermaid(diff, 2); !strings.Contains(dm, "Truncated: showing 2 of 3 nodes") {
		t.Errorf("expected diff mermaid truncation:\n%s", dm)
	}
	if GraphMermaid(nil, 0) == "" || BlastMermaid(nil, nil, 0) == "" || DiffMermaid(nil, 0) == "" {
		t.Error("expected valid header for nil mermaid inputs")
	}
}
