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
	"errors"
	"fmt"
	"sort"
	"strings"
)

// NamedCount holds a labeled integer count sorted deterministically for charts and tables.
type NamedCount struct {
	Name  string  `json:"name"`
	Count int     `json:"count"`
	Pct   float64 `json:"pct"`
}

// DepthBucket counts packages whose shortest distance from any root equals Depth.
type DepthBucket struct {
	Depth int     `json:"depth"`
	Count int     `json:"count"`
	Pct   float64 `json:"pct"`
}

// PackageMetric summarizes structural fan-in/fan-out properties for one package.
type PackageMetric struct {
	SPDXID          string `json:"spdxId"`
	Name            string `json:"name"`
	Version         string `json:"version,omitempty"`
	DirectFanIn     int    `json:"directFanIn"`
	DirectFanOut    int    `json:"directFanOut"`
	TotalDownstream int    `json:"totalDownstream"`
}

// RiskyPackageMetric summarizes a vulnerability-matched package ranked by reachability risk.
type RiskyPackageMetric struct {
	SPDXID          string  `json:"spdxId"`
	Name            string  `json:"name"`
	Version         string  `json:"version,omitempty"`
	MaxSeverity     string  `json:"maxSeverity,omitempty"`
	VulnCount       int     `json:"vulnCount"`
	TotalDownstream int     `json:"totalDownstream"`
	Reachable       bool    `json:"reachable"`
	RiskScore       float64 `json:"riskScore"`
	RiskLevel       string  `json:"riskLevel"`
}

// VulnMetrics summarizes offline vulnerability exposure correlated against the graph.
type VulnMetrics struct {
	Source              string               `json:"source"`
	TotalFindings       int                  `json:"totalFindings"`
	MatchedPackages     int                  `json:"matchedPackages"`
	SuppressedByVEX     int                  `json:"suppressedByVex"`
	ReachablePackages   int                  `json:"reachablePackages"`
	UnreachablePackages int                  `json:"unreachablePackages"`
	SeverityCounts      map[string]int       `json:"severityCounts"`
	OverallRiskScore    float64              `json:"overallRiskScore"`
	OverallRiskLevel    string               `json:"overallRiskLevel"`
	TopRiskyPackages    []RiskyPackageMetric `json:"topRiskyPackages,omitempty"`
}

// Insight is a concrete, developer-facing recommendation derived from graph metrics.
type Insight struct {
	Level  string `json:"level"` // "good", "warn", "critical", "info"
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Action string `json:"action,omitempty"`
}

// GraphMetrics holds comprehensive structural, hygiene, and optional risk metrics
// computed offline from a dependency graph.
type GraphMetrics struct {
	Format             string          `json:"format,omitempty"`
	SpecVersion        string          `json:"specVersion,omitempty"`
	Scope              Scope           `json:"scope"`
	PackageCount       int             `json:"packageCount"`
	EdgeCount          int             `json:"edgeCount"`
	RootCount          int             `json:"rootCount"`
	DirectDepCount     int             `json:"directDepCount"`
	TransitiveDepCount int             `json:"transitiveDepCount"`
	OrphanCount        int             `json:"orphanCount"`
	LeafCount          int             `json:"leafCount"`
	CycleCount         int             `json:"cycleCount"`
	LinkEdgeCount      int             `json:"linkEdgeCount"`
	DanglingRefs       int             `json:"danglingRefs"`
	DuplicateEdges     int             `json:"duplicateEdges"`
	SelfEdges          int             `json:"selfEdges"`
	MaxDepth           int             `json:"maxDepth"`
	AvgDepth           float64         `json:"avgDepth"`
	AvgOutDegree       float64         `json:"avgOutDegree"`
	MaxInDegree        int             `json:"maxInDegree"`
	MaxOutDegree       int             `json:"maxOutDegree"`
	GraphDensity       float64         `json:"graphDensity"`
	AmplificationRatio float64         `json:"amplificationRatio"`
	PURLCoveragePct    float64         `json:"purlCoveragePct"`
	VersionCoveragePct float64         `json:"versionCoveragePct"`
	LicenseCoveragePct float64         `json:"licenseCoveragePct,omitempty"`
	CopyleftCount      int             `json:"copyleftCount,omitempty"`
	LinkedCoveragePct  float64         `json:"linkedCoveragePct"`
	HealthScore        int             `json:"healthScore"`
	HealthGrade        string          `json:"healthGrade"`
	DepthDistribution  []DepthBucket   `json:"depthDistribution"`
	Ecosystems         []NamedCount    `json:"ecosystems"`
	Licenses           []NamedCount    `json:"licenses,omitempty"`
	CopyleftPackages   []string        `json:"copyleftPackages,omitempty"`
	RelationshipTypes  []NamedCount    `json:"relationshipTypes"`
	TopChokepoints     []Chokepoint    `json:"topChokepoints"`
	TopFanIn           []PackageMetric `json:"topFanIn"`
	Vulns              *VulnMetrics    `json:"vulns,omitempty"`
	Insights           []Insight       `json:"insights"`
}

// ComputeMetrics computes structural, ecosystem, hygiene, depth-distribution,
// chokepoint, and actionable developer insights for the graph.
func (g *Graph) ComputeMetrics(ctx context.Context, top int, opts BlastOptions) (*GraphMetrics, error) {
	if g == nil {
		return nil, errors.New("cannot compute metrics on nil graph")
	}
	if top <= 0 {
		top = 5
	}

	d := g.Diagnostics
	ids := g.SortedIDs()
	n := len(ids)

	m := &GraphMetrics{
		Format:            string(d.Format),
		SpecVersion:       d.SpecVersion,
		Scope:             d.Scope,
		PackageCount:      n,
		RootCount:         len(d.RootIDs),
		CycleCount:        d.CycleCount,
		LinkEdgeCount:     d.LinkEdges,
		DanglingRefs:      d.DanglingRefs,
		DuplicateEdges:    d.DuplicateEdges,
		SelfEdges:         d.SelfEdges,
		PURLCoveragePct:   round1(d.PURLCoveragePct),
		DepthDistribution: make([]DepthBucket, 0),
		Ecosystems:        make([]NamedCount, 0),
		RelationshipTypes: make([]NamedCount, 0),
		TopChokepoints:    make([]Chokepoint, 0),
		TopFanIn:          make([]PackageMetric, 0),
		Insights:          make([]Insight, 0),
	}

	if n == 0 {
		m.HealthScore = 100
		m.HealthGrade = "A"
		return m, nil
	}

	ecoCounts := make(map[string]int)
	licCounts := make(map[string]int)
	var copyleftPkgs []string
	withVersion := 0
	withLicense := 0
	linkedNodes := 0
	edgeCount := 0
	maxIn := 0
	maxOut := 0
	orphans := 0
	leaves := 0

	for _, id := range ids {
		pkg := g.Packages[id]
		if pkg.VersionInfo != "" {
			withVersion++
		}
		if len(pkg.Licenses) > 0 {
			withLicense++
			isCopyleft := false
			for _, lic := range pkg.Licenses {
				licCounts[lic]++
				if IsCopyleftLicense(lic) {
					isCopyleft = true
				}
			}
			if isCopyleft {
				label := pkg.Name
				if pkg.Group != "" {
					label = pkg.Group + "/" + label
				}
				if label == "" {
					label = id
				}
				copyleftPkgs = append(copyleftPkgs, label)
			}
		}
		eco := EcosystemFromPURLs(pkg.PURLs())
		ecoCounts[eco]++

		inDeg := len(g.Reverse[id])
		outDeg := len(g.Adjacency[id])
		edgeCount += outDeg
		if inDeg > maxIn {
			maxIn = inDeg
		}
		if outDeg > maxOut {
			maxOut = outDeg
		}
		if inDeg == 0 && outDeg == 0 {
			orphans++
		} else {
			linkedNodes++
		}
		if outDeg == 0 && inDeg > 0 {
			leaves++
		}
	}

	m.EdgeCount = edgeCount
	m.OrphanCount = orphans
	m.LeafCount = leaves
	m.MaxInDegree = maxIn
	m.MaxOutDegree = maxOut
	m.AvgOutDegree = round2(float64(edgeCount) / float64(n))
	m.VersionCoveragePct = round1(float64(withVersion) * 100 / float64(n))
	m.LicenseCoveragePct = round1(float64(withLicense) * 100 / float64(n))
	m.CopyleftCount = len(copyleftPkgs)
	sort.Strings(copyleftPkgs)
	m.CopyleftPackages = copyleftPkgs
	m.LinkedCoveragePct = round1(float64(linkedNodes) * 100 / float64(n))
	if n > 1 {
		m.GraphDensity = round3(float64(edgeCount) / float64(n*(n-1)))
	}

	// Multi-source forward BFS from declared/inferred roots to measure depth distribution.
	depths := g.computeRootDepths()
	depthCounts := make(map[int]int)
	depthSum := 0
	reachableCount := 0
	maxDepth := 0
	directDeps := 0
	transitiveDeps := 0

	for _, depth := range depths {
		depthCounts[depth]++
		depthSum += depth
		reachableCount++
		if depth > maxDepth {
			maxDepth = depth
		}
		if depth == 1 {
			directDeps++
		} else if depth >= 2 {
			transitiveDeps++
		}
	}

	m.MaxDepth = maxDepth
	m.DirectDepCount = directDeps
	m.TransitiveDepCount = transitiveDeps
	if reachableCount > 0 {
		m.AvgDepth = round2(float64(depthSum) / float64(reachableCount))
	}
	if directDeps > 0 {
		m.AmplificationRatio = round2(float64(transitiveDeps) / float64(directDeps))
	}

	depthKeys := make([]int, 0, len(depthCounts))
	for dk := range depthCounts {
		depthKeys = append(depthKeys, dk)
	}
	sort.Ints(depthKeys)
	for _, dk := range depthKeys {
		c := depthCounts[dk]
		m.DepthDistribution = append(m.DepthDistribution, DepthBucket{
			Depth: dk,
			Count: c,
			Pct:   round1(float64(c) * 100 / float64(reachableCount)),
		})
	}

	m.Ecosystems = sortedNamedCounts(ecoCounts, n)
	if len(licCounts) > 0 {
		m.Licenses = sortedNamedCounts(licCounts, withLicense)
	}
	if edgeCount > 0 {
		m.RelationshipTypes = sortedNamedCounts(d.IncludedByType, edgeCount)
	}

	// Compute all chokepoints once (fast SCC-DAG bitset path when unlimited depth).
	allCPs, err := g.Chokepoints(ctx, 0, opts)
	if err != nil {
		return nil, err
	}
	if len(allCPs) > top {
		m.TopChokepoints = append(m.TopChokepoints, allCPs[:top]...)
	} else {
		m.TopChokepoints = append(m.TopChokepoints, allCPs...)
	}

	impactByID := make(map[string]int, len(allCPs))
	for _, cp := range allCPs {
		impactByID[cp.SPDXID] = cp.TotalDownstream
	}

	fanIn := make([]PackageMetric, 0, n)
	for _, id := range ids {
		pkg := g.Packages[id]
		name := pkg.Name
		if pkg.Group != "" {
			name = pkg.Group + "/" + name
		}
		fanIn = append(fanIn, PackageMetric{
			SPDXID:          id,
			Name:            name,
			Version:         pkg.VersionInfo,
			DirectFanIn:     len(g.Reverse[id]),
			DirectFanOut:    len(g.Adjacency[id]),
			TotalDownstream: impactByID[id],
		})
	}
	sort.Slice(fanIn, func(i, j int) bool {
		if fanIn[i].DirectFanIn != fanIn[j].DirectFanIn {
			return fanIn[i].DirectFanIn > fanIn[j].DirectFanIn
		}
		if fanIn[i].TotalDownstream != fanIn[j].TotalDownstream {
			return fanIn[i].TotalDownstream > fanIn[j].TotalDownstream
		}
		return fanIn[i].SPDXID < fanIn[j].SPDXID
	})
	if len(fanIn) > top {
		fanIn = fanIn[:top]
	}
	m.TopFanIn = fanIn

	m.HealthScore, m.HealthGrade = computeHealthGrade(m)
	m.Insights = generateInsights(m)
	return m, nil
}

// ReachableFromRoots returns the set of package IDs reachable by following
// dependency edges (Adjacency) from any root node.
func (g *Graph) ReachableFromRoots() map[string]bool {
	depths := g.computeRootDepths()
	out := make(map[string]bool, len(depths))
	for id := range depths {
		out[id] = true
	}
	return out
}

func (g *Graph) computeRootDepths() map[string]int {
	depths := make(map[string]int, len(g.Packages))
	queue := make([]string, 0, len(g.Diagnostics.RootIDs))
	for _, rootID := range g.Diagnostics.RootIDs {
		if _, ok := g.Packages[rootID]; !ok {
			continue
		}
		if _, seen := depths[rootID]; seen {
			continue
		}
		depths[rootID] = 0
		queue = append(queue, rootID)
	}
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		nextDepth := depths[cur] + 1
		for _, dep := range g.Adjacency[cur] {
			if _, seen := depths[dep]; seen {
				continue
			}
			depths[dep] = nextDepth
			queue = append(queue, dep)
		}
	}
	return depths
}

// EcosystemFromPURLs extracts the PURL package ecosystem (e.g. "npm", "golang",
// "pypi", "maven") from the first valid PURL, or "unknown" if none exist.
func EcosystemFromPURLs(purls []string) string {
	for _, p := range purls {
		if !strings.HasPrefix(p, "pkg:") {
			continue
		}
		rest := strings.TrimPrefix(p, "pkg:")
		if slash := strings.IndexByte(rest, '/'); slash > 0 {
			eco := strings.ToLower(strings.TrimSpace(rest[:slash]))
			if eco != "" {
				return eco
			}
		}
	}
	return "unknown"
}

func sortedNamedCounts(counts map[string]int, total int) []NamedCount {
	out := make([]NamedCount, 0, len(counts))
	for k, v := range counts {
		if v == 0 {
			continue
		}
		pct := 0.0
		if total > 0 {
			pct = round1(float64(v) * 100 / float64(total))
		}
		out = append(out, NamedCount{Name: k, Count: v, Pct: pct})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func computeHealthGrade(m *GraphMetrics) (int, string) {
	score := 100
	if m.PURLCoveragePct < 100 {
		penalty := int((100.0 - m.PURLCoveragePct) * 0.25)
		if penalty > 25 {
			penalty = 25
		}
		score -= penalty
	}
	if m.VersionCoveragePct < 100 {
		penalty := int((100.0 - m.VersionCoveragePct) * 0.15)
		if penalty > 15 {
			penalty = 15
		}
		score -= penalty
	}
	if m.CycleCount > 0 {
		penalty := m.CycleCount * 10
		if penalty > 25 {
			penalty = 25
		}
		score -= penalty
	}
	if m.DanglingRefs > 0 {
		penalty := m.DanglingRefs * 2
		if penalty > 15 {
			penalty = 15
		}
		score -= penalty
	}
	if m.MaxDepth >= 8 {
		score -= 10
	} else if m.MaxDepth >= 5 {
		score -= 5
	}
	if m.PackageCount > 1 && m.EdgeCount > 0 {
		orphanPct := float64(m.OrphanCount) * 100 / float64(m.PackageCount)
		if orphanPct >= 30 {
			score -= 10
		} else if orphanPct >= 10 {
			score -= 5
		}
	}
	if score < 0 {
		score = 0
	}
	switch {
	case score >= 90:
		return score, "A"
	case score >= 80:
		return score, "B"
	case score >= 70:
		return score, "C"
	case score >= 60:
		return score, "D"
	default:
		return score, "F"
	}
}

func generateInsights(m *GraphMetrics) []Insight {
	var out []Insight

	if m.CycleCount > 0 {
		out = append(out, Insight{
			Level:  "warn",
			Title:  fmt.Sprintf("%d dependency cycle SCC(s) detected", m.CycleCount),
			Detail: "Circular dependencies amplify blast radius across every package inside the cycle.",
			Action: "Run `chainrisk inspect --fail-on-cycles` to gate cycles in CI.",
		})
	} else if m.EdgeCount > 0 {
		out = append(out, Insight{
			Level:  "good",
			Title:  "Acyclic dependency graph",
			Detail: "Zero circular dependency SCCs detected in this scope.",
		})
	}

	if m.PURLCoveragePct < 90 {
		out = append(out, Insight{
			Level:  "warn",
			Title:  fmt.Sprintf("PURL coverage is %.1f%%", m.PURLCoveragePct),
			Detail: "Packages missing PURLs cannot be reliably matched against Trivy, Grype, OSV, or OpenVEX reports.",
			Action: "Generate SBOMs with Syft/Trivy PURL identifiers and enforce `--min-purl-coverage=90`.",
		})
	}

	if m.DanglingRefs > 0 {
		out = append(out, Insight{
			Level:  "warn",
			Title:  fmt.Sprintf("%d dangling relationship reference(s)", m.DanglingRefs),
			Detail: "Incomplete edge targets can hide downstream blast paths from analysis.",
			Action: "Check with `chainrisk inspect --fail-on-dangling`.",
		})
	}

	if m.AmplificationRatio >= 3.0 {
		out = append(out, Insight{
			Level:  "warn",
			Title:  fmt.Sprintf("High transitive amplification (%.2fx)", m.AmplificationRatio),
			Detail: fmt.Sprintf("Each direct dependency pulls in %.2f transitive packages on average (%d direct → %d transitive).", m.AmplificationRatio, m.DirectDepCount, m.TransitiveDepCount),
			Action: "Review heavy dependencies with `chainrisk chokepoints` to trim unnecessary trees.",
		})
	} else if m.DirectDepCount > 0 {
		out = append(out, Insight{
			Level:  "good",
			Title:  fmt.Sprintf("Healthy transitive amplification (%.2fx)", m.AmplificationRatio),
			Detail: fmt.Sprintf("Dependency tree stays compact (%d direct, %d transitive).", m.DirectDepCount, m.TransitiveDepCount),
		})
	}

	if m.MaxDepth >= 6 {
		out = append(out, Insight{
			Level:  "warn",
			Title:  fmt.Sprintf("Deep dependency chain (max depth %d)", m.MaxDepth),
			Detail: "Deeper trees make upgrades harder to coordinate and obscure vulnerability provenance.",
			Action: "Trace paths to deep packages with `chainrisk blast --target=<pkg> --show-paths`.",
		})
	}

	if m.PackageCount > 1 && m.EdgeCount > 0 && m.OrphanCount > 0 {
		pct := float64(m.OrphanCount) * 100 / float64(m.PackageCount)
		if pct >= 10 {
			out = append(out, Insight{
				Level:  "info",
				Title:  fmt.Sprintf("%d orphan package(s) (%.1f%%)", m.OrphanCount, pct),
				Detail: "These components have no incoming or outgoing edges in the current scope.",
				Action: "Try `--include-contains` or `--scope=all` if relationships use containment or dev links.",
			})
		}
	}

	if len(m.TopChokepoints) > 0 && m.TopChokepoints[0].TotalDownstream > 0 && m.PackageCount > 0 {
		topCP := m.TopChokepoints[0]
		share := float64(topCP.TotalDownstream) * 100 / float64(m.PackageCount)
		if share >= 40 {
			out = append(out, Insight{
				Level:  "info",
				Title:  fmt.Sprintf("Top chokepoint %q impacts %.0f%% of the graph", topCP.Name, share),
				Detail: fmt.Sprintf("%d downstream component(s) depend on it directly or transitively.", topCP.TotalDownstream),
				Action: fmt.Sprintf("Run `chainrisk blast --target=%s --show-paths --score` for full exposure.", topCP.Name),
			})
		}
	}

	if m.CopyleftCount > 0 {
		out = append(out, Insight{
			Level:  "warn",
			Title:  fmt.Sprintf("%d package(s) carry copyleft licenses", m.CopyleftCount),
			Detail: fmt.Sprintf("Detected copyleft/weak-copyleft terms on: %s.", strings.Join(m.CopyleftPackages[:minInt(5, len(m.CopyleftPackages))], ", ")),
			Action: "Review obligations or gate in CI with `--fail-on-copyleft`.",
		})
	}

	if len(out) == 0 {
		out = append(out, Insight{
			Level:  "good",
			Title:  "Clean SBOM baseline",
			Detail: "All structural and hygiene checks look solid.",
		})
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// IsCopyleftLicense reports whether an SPDX license identifier or compound
// expression references a strong or weak copyleft family (AGPL, GPL, LGPL,
// SSPL, CPL, CDDL, EPL, MPL).
func IsCopyleftLicense(expr string) bool {
	if strings.TrimSpace(expr) == "" {
		return false
	}
	upper := strings.ToUpper(expr)
	tokens := strings.FieldsFunc(upper, func(r rune) bool {
		return r == ' ' || r == '(' || r == ')' || r == '/' || r == ',' || r == ';'
	})
	for _, tok := range tokens {
		for _, prefix := range []string{"AGPL", "GPL", "LGPL", "SSPL", "CPL", "CDDL", "EPL", "MPL"} {
			if tok == prefix || strings.HasPrefix(tok, prefix+"-") || strings.HasPrefix(tok, prefix+"V") {
				return true
			}
		}
	}
	return false
}
