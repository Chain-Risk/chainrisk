/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package graph

import (
	"math"
	"strings"
)

// DefaultDepthDecay controls how strongly risk attenuates per hop along a
// shortest downstream propagation path.
const DefaultDepthDecay = 0.7

// ScoreInput supplies optional offline vulnerability, VEX, EPSS, and KEV
// context when scoring a blast radius.
type ScoreInput struct {
	MaxSeverity     string  // CRITICAL, HIGH, MEDIUM, MODERATE, LOW, or empty
	VulnCount       int     // Active (non-VEX-suppressed) vulnerability findings on target
	SuppressedByVEX bool    // True when all findings on target are suppressed via OpenVEX
	MaxEPSS         float64 // Optional FIRST EPSS score in [0, 1]
	InKEV           bool    // Optional CISA KEV active-exploitation indicator
	DepthDecay      float64 // Defaults to DefaultDepthDecay when <= 0 or > 1
}

// RiskScore captures a deterministic 0-100 offline reachability risk score and
// the contributing factors behind it.
type RiskScore struct {
	Score           float64 `json:"score"`
	Level           string  `json:"level"`
	WeightedImpact  float64 `json:"weightedImpact"`
	ImpactFactor    float64 `json:"impactFactor"`
	AvgLinkWeight   float64 `json:"avgLinkWeight"`
	AvgDepthDecay   float64 `json:"avgDepthDecay"`
	SeverityFactor  float64 `json:"severityFactor"`
	EPSSScore       float64 `json:"epssScore,omitempty"`
	InKEV           bool    `json:"inKev,omitempty"`
	ExploitBoost    float64 `json:"exploitBoost,omitempty"`
	MaxSeverity     string  `json:"maxSeverity,omitempty"`
	VulnCount       int     `json:"vulnCount,omitempty"`
	SuppressedByVEX bool    `json:"suppressedByVex,omitempty"`
	DepthDecay      float64 `json:"depthDecay"`
	Formula         string  `json:"formula"`
}

// LinkWeight returns the propagation weight for an SPDX/IR relationship type.
// Static and dynamic binary links propagate with full weight; standard runtime
// dependency edges carry high weight; dev/build/optional edges carry lower weight.
func LinkWeight(relType string) float64 {
	switch strings.ToUpper(strings.TrimSpace(relType)) {
	case "STATIC_LINK", "DYNAMIC_LINK":
		return 1.0
	case "DEPENDS_ON", "DEPENDENCY_OF", "RUNTIME_DEPENDENCY_OF":
		return 0.9
	case "CONTAINS":
		return 0.7
	case "DEV_DEPENDENCY_OF", "DEV_TOOL_OF", "BUILD_DEPENDENCY_OF", "BUILD_TOOL_OF", "OPTIONAL_DEPENDENCY_OF":
		return 0.5
	default:
		return 0.85
	}
}

// SeverityMultiplier converts a normalized severity string into a risk factor
// in [0.0, 1.0]. When no vulnerability report is matched, a structural baseline
// of 0.25 is returned so high-blast-radius chokepoints still register exposure.
func SeverityMultiplier(severity string) float64 {
	switch strings.ToUpper(strings.TrimSpace(severity)) {
	case "CRITICAL":
		return 1.0
	case "HIGH":
		return 0.8
	case "MEDIUM", "MODERATE":
		return 0.55
	case "LOW":
		return 0.3
	default:
		return 0.25
	}
}

// RiskLevel maps a numeric score in [0, 100] to a human-readable band.
func RiskLevel(score float64) string {
	switch {
	case score >= 80:
		return "CRITICAL"
	case score >= 60:
		return "HIGH"
	case score >= 35:
		return "MEDIUM"
	case score >= 15:
		return "LOW"
	default:
		return "MINIMAL"
	}
}

// ComputeRiskScore computes a deterministic offline reachability risk score
// for res using depth decay, edge link-type weights along each shortest path,
// vulnerability severity, optional EPSS/KEV signals, and OpenVEX suppression.
func (g *Graph) ComputeRiskScore(res *BlastResult, input ScoreInput) *RiskScore {
	if res == nil {
		return nil
	}
	decay := input.DepthDecay
	if decay <= 0 || decay > 1 {
		decay = DefaultDepthDecay
	}

	sevFactor := SeverityMultiplier(input.MaxSeverity)
	if input.SuppressedByVEX && input.VulnCount == 0 {
		sevFactor = 0
	}

	var weightedSum, decaySum, linkSum float64
	for _, entry := range res.Impacted {
		d := entry.Depth
		if d < 1 {
			d = 1
		}
		df := math.Pow(decay, float64(d-1))
		lw := pathMinLinkWeight(g, entry.ShortestPath)
		weightedSum += df * lw
		decaySum += df
		linkSum += lw
	}

	avgDecay := 0.0
	avgLink := 0.0
	if len(res.Impacted) > 0 {
		avgDecay = decaySum / float64(len(res.Impacted))
		avgLink = linkSum / float64(len(res.Impacted))
	}

	// Smooth saturation so 1 direct hit produces a clear signal (~0.20) while
	// broad transitive reach approaches 1.0 asymptotically.
	impactFactor := 0.0
	if weightedSum > 0 {
		impactFactor = 1.0 - math.Exp(-weightedSum/4.0)
	}

	// Optional offline exploit-likelihood multiplier (capped at 1.4x, disabled when VEX-suppressed).
	exploitBoost := 1.0
	if sevFactor > 0 {
		if input.MaxEPSS > 0 {
			e := input.MaxEPSS
			if e > 1 {
				e = 1
			}
			exploitBoost += 0.25 * e
		}
		if input.InKEV {
			exploitBoost += 0.2
		}
		if exploitBoost > 1.4 {
			exploitBoost = 1.4
		}
	}

	score := round1(100.0 * impactFactor * sevFactor * exploitBoost)
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	return &RiskScore{
		Score:           score,
		Level:           RiskLevel(score),
		WeightedImpact:  round2(weightedSum),
		ImpactFactor:    round3(impactFactor),
		AvgLinkWeight:   round3(avgLink),
		AvgDepthDecay:   round3(avgDecay),
		SeverityFactor:  round2(sevFactor),
		EPSSScore:       round3(input.MaxEPSS),
		InKEV:           input.InKEV,
		ExploitBoost:    round2(exploitBoost),
		MaxSeverity:     strings.ToUpper(strings.TrimSpace(input.MaxSeverity)),
		VulnCount:       input.VulnCount,
		SuppressedByVEX: input.SuppressedByVEX,
		DepthDecay:      decay,
		Formula:         "min(100, 100 * (1 - exp(-weightedImpact / 4)) * severityFactor * exploitBoost)",
	}
}

func pathMinLinkWeight(g *Graph, path []string) float64 {
	if g == nil || len(path) < 2 {
		return 0.9
	}
	// Shortest path runs target -> ... -> impacted node (reverse direction),
	// whereas Adjacency / EdgeTypes are stored dependent -> dependency.
	minW := 1.0
	for i := 0; i < len(path)-1; i++ {
		dep := path[i]
		dependent := path[i+1]
		w := LinkWeight(g.EdgeType(dependent, dep))
		if w < minW {
			minW = w
		}
	}
	return minW
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }
func round2(v float64) float64 { return math.Round(v*100) / 100 }
func round3(v float64) float64 { return math.Round(v*1000) / 1000 }
