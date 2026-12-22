/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package format

import (
	"fmt"
	"path/filepath"

	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sanitize"
)

const (
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion = "2.1.0"
	sarifInfoURI = "https://github.com/Chain-Risk/chainrisk"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string           `json:"id"`
	ShortDescription sarifTextWrapper `json:"shortDescription"`
}

type sarifResult struct {
	RuleID    string           `json:"ruleId"`
	Level     string           `json:"level"`
	Message   sarifTextWrapper `json:"message"`
	Locations []sarifLocation  `json:"locations"`
}

type sarifTextWrapper struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

func safeURI(path string) string {
	if path == "" || path == "-" {
		return "stdin"
	}
	return filepath.ToSlash(sanitize.Terminal(path))
}

func newSARIFLog(toolVersion string, rules []sarifRule, results []sarifResult) sarifLog {
	if toolVersion == "" {
		toolVersion = "dev"
	}
	if results == nil {
		results = make([]sarifResult, 0)
	}
	return sarifLog{
		Schema:  sarifSchema,
		Version: sarifVersion,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "chainrisk",
						InformationURI: sarifInfoURI,
						Version:        sanitize.Terminal(toolVersion),
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}
}

// InspectSARIF renders graph diagnostics warnings as SARIF v2.1.0.
func InspectSARIF(toolVersion, artifact string, d graph.GraphDiagnostics) ([]byte, error) {
	rules := []sarifRule{{ID: "CR001", ShortDescription: sarifTextWrapper{Text: "SBOM completeness warning"}}}
	uri := safeURI(artifact)
	results := make([]sarifResult, 0, len(d.Warnings))
	for _, w := range d.Warnings {
		results = append(results, sarifResult{
			RuleID:    "CR001",
			Level:     "warning",
			Message:   sarifTextWrapper{Text: sanitize.Terminal(w)},
			Locations: []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: uri}}}},
		})
	}
	return MarshalJSON(newSARIFLog(toolVersion, rules, results))
}

// BlastSARIF renders blast-radius findings as SARIF v2.1.0.
func BlastSARIF(toolVersion, artifact string, g *graph.Graph, res *graph.BlastResult, policyFailed bool) ([]byte, error) {
	rules := []sarifRule{{ID: "CR002", ShortDescription: sarifTextWrapper{Text: "Downstream dependency blast radius"}}}
	uri := safeURI(artifact)
	level := "note"
	if policyFailed {
		level = "error"
	} else if res.TotalDownstream > 0 {
		level = "warning"
	}
	msg := fmt.Sprintf("Target %s impacts %d downstream component(s) (%d direct, %d transitive)",
		sanitize.Terminal(g.DisplayLabel(res.TargetID)),
		res.TotalDownstream, res.DirectCount, res.TransitiveCount)
	results := []sarifResult{{
		RuleID:    "CR002",
		Level:     level,
		Message:   sarifTextWrapper{Text: msg},
		Locations: []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: uri}}}},
	}}
	return MarshalJSON(newSARIFLog(toolVersion, rules, results))
}

// ChokepointsSARIF renders top chokepoints as SARIF v2.1.0.
func ChokepointsSARIF(toolVersion, artifact string, g *graph.Graph, cps []graph.Chokepoint) ([]byte, error) {
	rules := []sarifRule{{ID: "CR003", ShortDescription: sarifTextWrapper{Text: "High-impact dependency chokepoint"}}}
	uri := safeURI(artifact)
	results := make([]sarifResult, 0, len(cps))
	for _, cp := range cps {
		level := "note"
		if cp.TotalDownstream > 0 {
			level = "warning"
		}
		msg := fmt.Sprintf("Chokepoint %s impacts %d downstream component(s) (%d direct, %d transitive)",
			sanitize.Terminal(g.DisplayLabel(cp.SPDXID)),
			cp.TotalDownstream, cp.DirectCount, cp.TransitiveCount)
		results = append(results, sarifResult{
			RuleID:    "CR003",
			Level:     level,
			Message:   sarifTextWrapper{Text: msg},
			Locations: []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: uri}}}},
		})
	}
	return MarshalJSON(newSARIFLog(toolVersion, rules, results))
}

// DiffSARIF renders diff high-impact regressions (or all changes) as SARIF v2.1.0.
func DiffSARIF(toolVersion, headArtifact string, res *graph.DiffResult) ([]byte, error) {
	rules := []sarifRule{{ID: "CR004", ShortDescription: sarifTextWrapper{Text: "New or increased high-impact dependency"}}}
	uri := safeURI(headArtifact)
	results := make([]sarifResult, 0, len(res.NewHighImpact))
	for _, e := range res.NewHighImpact {
		msg := fmt.Sprintf("Package %s (%s) impact changed from %d to %d (delta %+d)",
			sanitize.Terminal(e.Name), sanitize.Terminal(e.SPDXID), e.OldImpact, e.NewImpact, e.DeltaImpact)
		results = append(results, sarifResult{
			RuleID:    "CR004",
			Level:     "error",
			Message:   sarifTextWrapper{Text: msg},
			Locations: []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: uri}}}},
		})
	}
	return MarshalJSON(newSARIFLog(toolVersion, rules, results))
}
