/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package format

import (
	"crypto/sha256"
	"encoding/hex"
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
	FullDescription  sarifTextWrapper `json:"fullDescription,omitempty"`
	HelpURI          string           `json:"helpUri,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifTextWrapper  `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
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

func fingerprint(parts ...string) map[string]string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	return map[string]string{
		"chainrisk/v1": hex.EncodeToString(h.Sum(nil))[:32],
	}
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
	rules := []sarifRule{{
		ID:               "CR001",
		ShortDescription: sarifTextWrapper{Text: "SBOM completeness warning"},
		FullDescription:  sarifTextWrapper{Text: "Reports missing edges, dangling references, self-edges, or missing PURL metadata that affect blast-radius completeness."},
		HelpURI:          sarifInfoURI + "#sbom-completeness",
	}}
	uri := safeURI(artifact)
	results := make([]sarifResult, 0, len(d.Warnings))
	for _, w := range d.Warnings {
		safeMsg := sanitize.Terminal(w)
		results = append(results, sarifResult{
			RuleID:              "CR001",
			Level:               "warning",
			Message:             sarifTextWrapper{Text: safeMsg},
			Locations:           []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: uri}}}},
			PartialFingerprints: fingerprint("CR001", uri, safeMsg),
		})
	}
	return MarshalJSON(newSARIFLog(toolVersion, rules, results))
}

// BlastSARIF renders blast-radius findings as SARIF v2.1.0.
func BlastSARIF(toolVersion, artifact string, g *graph.Graph, res *graph.BlastResult, policyFailed bool) ([]byte, error) {
	rules := []sarifRule{{
		ID:               "CR002",
		ShortDescription: sarifTextWrapper{Text: "Downstream dependency blast radius"},
		FullDescription:  sarifTextWrapper{Text: "Counts direct and transitive downstream components impacted if the target package fails or is compromised."},
		HelpURI:          sarifInfoURI + "#commands",
	}}
	uri := safeURI(artifact)
	level := "note"
	if policyFailed {
		level = "error"
	} else if res.TotalDownstream > 0 {
		level = "warning"
	}
	label := sanitize.Terminal(g.DisplayLabel(res.TargetID))
	msg := fmt.Sprintf("Target %s impacts %d downstream component(s) (%d direct, %d transitive)",
		label, res.TotalDownstream, res.DirectCount, res.TransitiveCount)
	results := []sarifResult{{
		RuleID:              "CR002",
		Level:               level,
		Message:             sarifTextWrapper{Text: msg},
		Locations:           []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: uri}}}},
		PartialFingerprints: fingerprint("CR002", uri, res.TargetID),
	}}
	return MarshalJSON(newSARIFLog(toolVersion, rules, results))
}

// ChokepointsSARIF renders top chokepoints as SARIF v2.1.0.
func ChokepointsSARIF(toolVersion, artifact string, g *graph.Graph, cps []graph.Chokepoint) ([]byte, error) {
	rules := []sarifRule{{
		ID:               "CR003",
		ShortDescription: sarifTextWrapper{Text: "High-impact dependency chokepoint"},
		FullDescription:  sarifTextWrapper{Text: "Identifies packages whose failure or compromise propagates to the largest set of downstream components."},
		HelpURI:          sarifInfoURI + "#commands",
	}}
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
			RuleID:              "CR003",
			Level:               level,
			Message:             sarifTextWrapper{Text: msg},
			Locations:           []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: uri}}}},
			PartialFingerprints: fingerprint("CR003", uri, cp.SPDXID),
		})
	}
	return MarshalJSON(newSARIFLog(toolVersion, rules, results))
}

// DiffSARIF renders diff high-impact regressions (or all added/changed entries
// when no high-impact threshold breaches exist) as SARIF v2.1.0.
func DiffSARIF(toolVersion, headArtifact string, res *graph.DiffResult) ([]byte, error) {
	rules := []sarifRule{{
		ID:               "CR004",
		ShortDescription: sarifTextWrapper{Text: "Dependency impact change"},
		FullDescription:  sarifTextWrapper{Text: "Reports newly added or impact-changed packages between base and head SBOMs."},
		HelpURI:          sarifInfoURI + "#commands",
	}}
	uri := safeURI(headArtifact)
	results := make([]sarifResult, 0)
	if len(res.NewHighImpact) > 0 {
		for _, e := range res.NewHighImpact {
			msg := fmt.Sprintf("Package %s (%s) impact changed from %d to %d (delta %+d)",
				sanitize.Terminal(e.Name), sanitize.Terminal(e.SPDXID), e.OldImpact, e.NewImpact, e.DeltaImpact)
			results = append(results, sarifResult{
				RuleID:              "CR004",
				Level:               "error",
				Message:             sarifTextWrapper{Text: msg},
				Locations:           []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: uri}}}},
				PartialFingerprints: fingerprint("CR004", uri, e.Key, "high"),
			})
		}
		return MarshalJSON(newSARIFLog(toolVersion, rules, results))
	}
	for _, e := range res.Added {
		msg := fmt.Sprintf("Added package %s (%s) with downstream impact %d",
			sanitize.Terminal(e.Name), sanitize.Terminal(e.Key), e.NewImpact)
		results = append(results, sarifResult{
			RuleID:              "CR004",
			Level:               "warning",
			Message:             sarifTextWrapper{Text: msg},
			Locations:           []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: uri}}}},
			PartialFingerprints: fingerprint("CR004", uri, e.Key, "added"),
		})
	}
	for _, e := range res.Changed {
		msg := fmt.Sprintf("Changed package %s (%s): version %s -> %s, impact %d -> %d (delta %+d)",
			sanitize.Terminal(e.Name), sanitize.Terminal(e.Key),
			sanitize.Terminal(e.OldVersion), sanitize.Terminal(e.NewVersion),
			e.OldImpact, e.NewImpact, e.DeltaImpact)
		results = append(results, sarifResult{
			RuleID:              "CR004",
			Level:               "note",
			Message:             sarifTextWrapper{Text: msg},
			Locations:           []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: uri}}}},
			PartialFingerprints: fingerprint("CR004", uri, e.Key, "changed"),
		})
	}
	return MarshalJSON(newSARIFLog(toolVersion, rules, results))
}
