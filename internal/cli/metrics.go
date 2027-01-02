/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Chain-Risk/chainrisk/internal/format"
	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sanitize"
	"github.com/Chain-Risk/chainrisk/internal/vuln"
)

type metricsJSON struct {
	SchemaVersion string              `json:"schemaVersion"`
	Command       string              `json:"command"`
	Metrics       *graph.GraphMetrics `json:"metrics"`
}

// palette applies optional ANSI styling only when color is enabled.
type palette struct {
	enabled bool
}

func newPalette(noColor bool) palette {
	return palette{enabled: !noColor}
}

func (p palette) wrap(code, s string) string {
	if !p.enabled || s == "" {
		return s
	}
	return code + s + "\x1b[0m"
}

func (p palette) bold(s string) string    { return p.wrap("\x1b[1m", s) }
func (p palette) dim(s string) string     { return p.wrap("\x1b[2m", s) }
func (p palette) cyan(s string) string    { return p.wrap("\x1b[36m", s) }
func (p palette) green(s string) string   { return p.wrap("\x1b[32m", s) }
func (p palette) yellow(s string) string  { return p.wrap("\x1b[33m", s) }
func (p palette) red(s string) string     { return p.wrap("\x1b[31m", s) }
func (p palette) magenta(s string) string { return p.wrap("\x1b[35m", s) }

func (p palette) gradeColor(grade, s string) string {
	switch grade {
	case "A":
		return p.green(p.bold(s))
	case "B":
		return p.cyan(p.bold(s))
	case "C":
		return p.yellow(p.bold(s))
	default:
		return p.red(p.bold(s))
	}
}

func (p palette) riskColor(level, s string) string {
	switch strings.ToUpper(level) {
	case "CRITICAL":
		return p.magenta(p.bold(s))
	case "HIGH":
		return p.red(p.bold(s))
	case "MEDIUM":
		return p.yellow(s)
	case "LOW":
		return p.cyan(s)
	default:
		return p.green(s)
	}
}

func renderBar(value, maxVal float64, width int) string {
	if width <= 0 {
		width = 16
	}
	filled := 0
	if maxVal > 0 && value > 0 {
		ratio := value / maxVal
		if ratio > 1 {
			ratio = 1
		}
		filled = int(ratio*float64(width) + 0.5)
		if filled == 0 {
			filled = 1
		}
		if filled > width {
			filled = width
		}
	}
	return strings.Repeat("█", filled) + strings.Repeat("░", width-filled)
}

func padRightRunes(s string, width int) string {
	n := utf8.RuneCountInString(s)
	if n >= width {
		return s
	}
	return s + strings.Repeat(" ", width-n)
}

func truncateRunes(s string, max int) string {
	if max <= 3 || utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max-1]) + "…"
}

// RunMetrics parses an SBOM file (or stdin when file is "-"), computes rich
// structural, hygiene, ecosystem, depth, chokepoint, and optional vulnerability
// metrics, and renders a crisp CLI dashboard (text), JSON, or Markdown output.
func RunMetrics(file string, stdin io.Reader, stdout, stderr io.Writer, opts Options) error {
	if _, err := applyPolicy(&opts, stderr); err != nil {
		return err
	}
	fmtType, err := opts.formatType()
	if err != nil {
		return wrapSanitizedErr(err)
	}
	result, err := loadSBOM(file, stdin, opts)
	if err != nil {
		return wrapParseErr(file, err)
	}
	buildOpts, err := opts.buildOptions()
	if err != nil {
		return wrapSanitizedErr(err)
	}
	g, err := graph.BuildGraph(result, buildOpts)
	if err != nil {
		return wrapSanitizedErr(err)
	}
	writeWarnings(stderr, g.Diagnostics.Warnings, opts.Quiet)

	vulns, err := loadVulns(opts, g, stderr)
	if err != nil {
		return err
	}
	intel, err := loadIntel(opts)
	if err != nil {
		return err
	}

	top := opts.Top
	if top <= 0 {
		top = 5
	}
	blastOpts := graph.BlastOptions{
		MaxDepth: opts.MaxDepth,
		MaxNodes: opts.MaxNodes,
		Timeout:  opts.Timeout,
	}
	m, err := g.ComputeMetrics(context.Background(), top, blastOpts)
	if err != nil {
		return wrapSanitizedErr(err)
	}
	if vulns != nil {
		m.Vulns = buildVulnMetrics(g, vulns, intel, top, blastOpts, opts.DepthDecay)
		m.Insights = appendVulnInsights(m.Insights, m.Vulns)
	}

	var out []byte
	switch fmtType {
	case format.FormatJSON:
		out, err = format.MarshalJSON(metricsJSON{
			SchemaVersion: format.SchemaVersion,
			Command:       "metrics",
			Metrics:       m,
		})
	case format.FormatMarkdown:
		out = []byte(format.MetricsMarkdown(m))
	case format.FormatMermaid:
		out = []byte(format.GraphMermaid(g, opts.MaxDiagramNodes))
	case format.FormatDOT:
		out = []byte(format.GraphDOT(g, opts.MaxDiagramNodes))
	case format.FormatSARIF:
		out, err = format.InspectSARIF(opts.ToolVersion, file, g.Diagnostics)
	default:
		out = renderMetricsText(m, newPalette(opts.NoColor))
	}
	if err != nil {
		return wrapSanitizedErr(err)
	}
	if err := writeOutput(stdout, out, opts); err != nil {
		return err
	}
	if opts.FailOnCopyleft && m.CopyleftCount > 0 {
		return wrapSanitizedErr(fmt.Errorf("%w: detected %d copyleft-licensed package(s)", ErrPolicyFailed, m.CopyleftCount))
	}
	d := g.Diagnostics
	if opts.FailOnCycles && d.CycleCount > 0 {
		return wrapSanitizedErr(fmt.Errorf("%w: detected %d dependency cycle SCC(s)", ErrPolicyFailed, d.CycleCount))
	}
	if opts.FailOnDangling && d.DanglingRefs > 0 {
		return wrapSanitizedErr(fmt.Errorf("%w: detected %d dangling relationship(s)", ErrPolicyFailed, d.DanglingRefs))
	}
	if opts.HasMinPURLCoverage && d.PURLCoveragePct < opts.MinPURLCoverage {
		return wrapSanitizedErr(fmt.Errorf("%w: PURL coverage %.1f%% < minimum %.1f%%", ErrPolicyFailed, d.PURLCoveragePct, opts.MinPURLCoverage))
	}
	return nil
}

func buildVulnMetrics(g *graph.Graph, rep *vuln.Report, intel *vuln.Intel, top int, blastOpts graph.BlastOptions, decay float64) *graph.VulnMetrics {
	reachable := g.ReachableFromRoots()
	vm := &graph.VulnMetrics{
		Source:          rep.Source,
		TotalFindings:   rep.TotalFindings,
		MatchedPackages: len(rep.ByPackageID),
		SuppressedByVEX: rep.SuppressedByVEX,
		SeverityCounts:  make(map[string]int),
	}

	risky := make([]graph.RiskyPackageMetric, 0, len(rep.ByPackageID))
	maxScore := 0.0
	for id, vs := range rep.ByPackageID {
		isReach := reachable[id]
		if isReach {
			vm.ReachablePackages++
		} else {
			vm.UnreachablePackages++
		}
		for _, f := range vs.Findings {
			sev := strings.ToUpper(strings.TrimSpace(f.Severity))
			if sev == "" {
				sev = "UNKNOWN"
			}
			vm.SeverityCounts[sev]++
		}
		blastRes, err := g.BlastRadius(context.Background(), id, blastOpts)
		if err != nil {
			continue
		}
		maxEPSS, inKEV := intel.Lookup(vs.Findings)
		rs := g.ComputeRiskScore(blastRes, graph.ScoreInput{
			MaxSeverity: vs.MaxSeverity,
			VulnCount:   vs.Count,
			MaxEPSS:     maxEPSS,
			InKEV:       inKEV,
			DepthDecay:  decay,
		})
		pkg := g.Packages[id]
		name := pkg.Name
		if pkg.Group != "" {
			name = pkg.Group + "/" + name
		}
		if rs.Score > maxScore {
			maxScore = rs.Score
		}
		risky = append(risky, graph.RiskyPackageMetric{
			SPDXID:          id,
			Name:            name,
			Version:         pkg.VersionInfo,
			MaxSeverity:     vs.MaxSeverity,
			VulnCount:       vs.Count,
			TotalDownstream: blastRes.TotalDownstream,
			Reachable:       isReach,
			RiskScore:       rs.Score,
			RiskLevel:       rs.Level,
		})
	}
	sort.Slice(risky, func(i, j int) bool {
		if risky[i].RiskScore != risky[j].RiskScore {
			return risky[i].RiskScore > risky[j].RiskScore
		}
		if risky[i].TotalDownstream != risky[j].TotalDownstream {
			return risky[i].TotalDownstream > risky[j].TotalDownstream
		}
		return risky[i].SPDXID < risky[j].SPDXID
	})
	if len(risky) > top {
		risky = risky[:top]
	}
	vm.TopRiskyPackages = risky
	vm.OverallRiskScore = maxScore
	vm.OverallRiskLevel = graph.RiskLevel(maxScore)
	return vm
}

func appendVulnInsights(insights []graph.Insight, vm *graph.VulnMetrics) []graph.Insight {
	if vm == nil {
		return insights
	}
	crit := vm.SeverityCounts["CRITICAL"]
	high := vm.SeverityCounts["HIGH"]
	if vm.MatchedPackages == 0 {
		out := append([]graph.Insight{{
			Level:  "good",
			Title:  "Zero active vulnerability matches",
			Detail: fmt.Sprintf("Checked %d finding(s) from %s (%d suppressed by OpenVEX).", vm.TotalFindings, vm.Source, vm.SuppressedByVEX),
		}}, insights...)
		return out
	}
	if crit > 0 || high > 0 {
		action := ""
		if len(vm.TopRiskyPackages) > 0 {
			action = fmt.Sprintf("Run `chainrisk blast --target=%s --show-paths --score` first.", vm.TopRiskyPackages[0].Name)
		}
		insights = append([]graph.Insight{{
			Level:  "critical",
			Title:  fmt.Sprintf("%d CRITICAL / %d HIGH active finding(s) across %d package(s)", crit, high, vm.MatchedPackages),
			Detail: fmt.Sprintf("%d vulnerable package(s) are reachable from roots; %d suppressed by OpenVEX.", vm.ReachablePackages, vm.SuppressedByVEX),
			Action: action,
		}}, insights...)
	}
	return insights
}

func renderMetricsText(m *graph.GraphMetrics, p palette) []byte {
	var buf bytes.Buffer
	const boxW = 62

	// Banner
	border := strings.Repeat("─", boxW)
	title := "ChainRisk Developer Metrics & Insights"
	spec := m.SpecVersion
	if spec == "" {
		spec = "unspecified"
	}
	subtitleRaw := fmt.Sprintf("%s %s  ·  scope: %s  ·  Health: %s (%d/100)",
		sanitize.Terminal(m.Format), sanitize.Terminal(spec), sanitize.Terminal(string(m.Scope)), m.HealthGrade, m.HealthScore)
	subtitlePlain := truncateRunes(subtitleRaw, boxW-4)
	gradeToken := fmt.Sprintf("%s (%d/100)", m.HealthGrade, m.HealthScore)
	subtitleStyled := strings.Replace(subtitlePlain, gradeToken, p.gradeColor(m.HealthGrade, gradeToken), 1)

	_, _ = fmt.Fprintf(&buf, "\n%s\n", p.cyan("╭"+border+"╮"))
	_, _ = fmt.Fprintf(&buf, "%s  %s%s  %s\n",
		p.cyan("│"),
		p.bold(title),
		strings.Repeat(" ", maxInt(0, boxW-4-utf8.RuneCountInString(title))),
		p.cyan("│"))
	_, _ = fmt.Fprintf(&buf, "%s  %s%s  %s\n",
		p.cyan("│"),
		subtitleStyled,
		strings.Repeat(" ", maxInt(0, boxW-4-utf8.RuneCountInString(subtitlePlain))),
		p.cyan("│"))
	_, _ = fmt.Fprintf(&buf, "%s\n\n", p.cyan("╰"+border+"╯"))

	// KPI Grid (3x3, exact 64-column width matching banner)
	writeKPIRow := func(cells [3][2]string) {
		_, _ = fmt.Fprint(&buf, p.dim("│"))
		for _, c := range cells {
			label := padRightRunes(c[0], 10)
			val := c[1]
			pad := maxInt(0, 8-utf8.RuneCountInString(val))
			_, _ = fmt.Fprintf(&buf, " %s%s%s %s", p.dim(label), strings.Repeat(" ", pad), p.bold(val), p.dim("│"))
		}
		_, _ = fmt.Fprintln(&buf)
	}
	kpiTop := "┌────────────────────┬────────────────────┬────────────────────┐"
	kpiMid := "├────────────────────┼────────────────────┼────────────────────┤"
	kpiBot := "└────────────────────┴────────────────────┴────────────────────┘"
	_, _ = fmt.Fprintln(&buf, p.dim(kpiTop))
	writeKPIRow([3][2]string{
		{"Packages", fmt.Sprintf("%d", m.PackageCount)},
		{"Edges", fmt.Sprintf("%d", m.EdgeCount)},
		{"Roots", fmt.Sprintf("%d", m.RootCount)},
	})
	_, _ = fmt.Fprintln(&buf, p.dim(kpiMid))
	writeKPIRow([3][2]string{
		{"Max Depth", fmt.Sprintf("%d", m.MaxDepth)},
		{"Avg Depth", fmt.Sprintf("%.2f", m.AvgDepth)},
		{"Amplif.", fmt.Sprintf("%.2fx", m.AmplificationRatio)},
	})
	_, _ = fmt.Fprintln(&buf, p.dim(kpiMid))
	writeKPIRow([3][2]string{
		{"Direct", fmt.Sprintf("%d", m.DirectDepCount)},
		{"Transitive", fmt.Sprintf("%d", m.TransitiveDepCount)},
		{"Density", fmt.Sprintf("%.3f", m.GraphDensity)},
	})
	_, _ = fmt.Fprintln(&buf, p.dim(kpiBot))

	// SBOM Quality & Hygiene
	writeMetricsSection(&buf, p, "SBOM QUALITY & HYGIENE")
	hygieneRows := []struct {
		label string
		pct   float64
	}{
		{"PURL Coverage", m.PURLCoveragePct},
		{"Version Coverage", m.VersionCoveragePct},
		{"Linked Packages", m.LinkedCoveragePct},
	}
	for _, row := range hygieneRows {
		bar := renderBar(row.pct, 100, 22)
		colored := p.green(bar)
		if row.pct < 70 {
			colored = p.red(bar)
		} else if row.pct < 90 {
			colored = p.yellow(bar)
		}
		_, _ = fmt.Fprintf(&buf, "  %s  %s  %5.1f%%\n", padRightRunes(row.label, 18), colored, row.pct)
	}
	_, _ = fmt.Fprintf(&buf, "  %s\n", p.dim(fmt.Sprintf("Cycles: %d  ·  Dangling: %d  ·  Orphans: %d  ·  Duplicates: %d  ·  Link Edges: %d",
		m.CycleCount, m.DanglingRefs, m.OrphanCount, m.DuplicateEdges, m.LinkEdgeCount)))

	// Ecosystem Breakdown
	if len(m.Ecosystems) > 0 {
		writeMetricsSection(&buf, p, "ECOSYSTEM BREAKDOWN")
		maxC := m.Ecosystems[0].Count
		for _, eco := range m.Ecosystems {
			label := truncateRunes(sanitize.Terminal(eco.Name), 16)
			bar := p.cyan(renderBar(float64(eco.Count), float64(maxC), 22))
			_, _ = fmt.Fprintf(&buf, "  %s  %s  %4d (%4.1f%%)\n", padRightRunes(label, 18), bar, eco.Count, eco.Pct)
		}
	}

	// License Breakdown
	if len(m.Licenses) > 0 {
		writeMetricsSection(&buf, p, "LICENSE BREAKDOWN")
		maxC := m.Licenses[0].Count
		limit := min(len(m.Licenses), 6)
		for _, lic := range m.Licenses[:limit] {
			label := truncateRunes(sanitize.Terminal(lic.Name), 16)
			bar := renderBar(float64(lic.Count), float64(maxC), 22)
			colored := p.green(bar)
			if graph.IsCopyleftLicense(lic.Name) {
				colored = p.yellow(bar)
			}
			_, _ = fmt.Fprintf(&buf, "  %s  %s  %4d (%4.1f%%)\n", padRightRunes(label, 18), colored, lic.Count, lic.Pct)
		}
		_, _ = fmt.Fprintf(&buf, "  %s\n", p.dim(fmt.Sprintf("License Coverage: %.1f%%  ·  Copyleft Packages: %d", m.LicenseCoveragePct, m.CopyleftCount)))
	}

	// Depth Distribution
	if len(m.DepthDistribution) > 0 {
		writeMetricsSection(&buf, p, "DEPENDENCY DEPTH DISTRIBUTION")
		maxC := 0
		for _, b := range m.DepthDistribution {
			if b.Count > maxC {
				maxC = b.Count
			}
		}
		for _, b := range m.DepthDistribution {
			var label string
			switch b.Depth {
			case 0:
				label = "depth 0 (root)"
			case 1:
				label = "depth 1 (direct)"
			default:
				label = fmt.Sprintf("depth %d", b.Depth)
			}
			bar := renderBar(float64(b.Count), float64(maxC), 22)
			colored := p.cyan(bar)
			if b.Depth >= 5 {
				colored = p.yellow(bar)
			}
			_, _ = fmt.Fprintf(&buf, "  %s  %s  %4d (%4.1f%%)\n", padRightRunes(label, 18), colored, b.Count, b.Pct)
		}
	}

	// Top Chokepoints
	if len(m.TopChokepoints) > 0 {
		writeMetricsSection(&buf, p, "TOP CHOKEPOINTS (DOWNSTREAM IMPACT)")
		maxImp := m.TopChokepoints[0].TotalDownstream
		for i, cp := range m.TopChokepoints {
			name := sanitize.Terminal(cp.Name)
			if cp.Version != "" {
				name += "@" + sanitize.Terminal(cp.Version)
			}
			name = truncateRunes(name, 26)
			bar := p.yellow(renderBar(float64(cp.TotalDownstream), float64(maxInt(1, maxImp)), 14))
			_, _ = fmt.Fprintf(&buf, "  %d. %s  %s  %3d  %s\n",
				i+1, padRightRunes(name, 26), bar, cp.TotalDownstream,
				p.dim(fmt.Sprintf("(%dd / %dt)", cp.DirectCount, cp.TransitiveCount)))
		}
	}

	// Vulnerability Exposure (when --vuln-report given)
	if m.Vulns != nil {
		vm := m.Vulns
		writeMetricsSection(&buf, p, "VULNERABILITY & RISK EXPOSURE")
		bar := renderBar(vm.OverallRiskScore, 100, 22)
		_, _ = fmt.Fprintf(&buf, "  %s  %s  %s %s\n",
			padRightRunes("Overall Risk", 18),
			p.riskColor(vm.OverallRiskLevel, bar),
			p.bold(fmt.Sprintf("%5.1f/100", vm.OverallRiskScore)),
			p.riskColor(vm.OverallRiskLevel, vm.OverallRiskLevel))
		_, _ = fmt.Fprintf(&buf, "  %s\n", p.dim(fmt.Sprintf("Source: %s  ·  Findings: %d  ·  Matched Pkgs: %d  ·  Reachable: %d  ·  VEX Suppressed: %d",
			sanitize.Terminal(vm.Source), vm.TotalFindings, vm.MatchedPackages, vm.ReachablePackages, vm.SuppressedByVEX)))
		for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"} {
			c := vm.SeverityCounts[sev]
			if c == 0 {
				continue
			}
			sbar := p.riskColor(sev, renderBar(float64(c), float64(maxInt(1, vm.TotalFindings)), 22))
			_, _ = fmt.Fprintf(&buf, "  %s  %s  %4d\n", padRightRunes(sev, 18), sbar, c)
		}
		if len(vm.TopRiskyPackages) > 0 {
			_, _ = fmt.Fprintln(&buf)
			for i, rp := range vm.TopRiskyPackages {
				label := sanitize.Terminal(rp.Name)
				if rp.Version != "" {
					label += "@" + sanitize.Terminal(rp.Version)
				}
				label = truncateRunes(label, 24)
				reach := "reachable"
				if !rp.Reachable {
					reach = "unreachable"
				}
				_, _ = fmt.Fprintf(&buf, "  %d. %s  %s  %s\n",
					i+1,
					padRightRunes(label, 24),
					p.riskColor(rp.RiskLevel, fmt.Sprintf("%5.1f (%s)", rp.RiskScore, rp.RiskLevel)),
					p.dim(fmt.Sprintf("impact=%d, vulns=%d, %s", rp.TotalDownstream, rp.VulnCount, reach)))
			}
		}
	}

	// Actionable Developer Insights
	if len(m.Insights) > 0 {
		writeMetricsSection(&buf, p, "DEVELOPER INSIGHTS")
		for _, ins := range m.Insights {
			var icon string
			switch ins.Level {
			case "good":
				icon = p.green("✔")
			case "critical":
				icon = p.red("✖")
			case "warn":
				icon = p.yellow("▲")
			default:
				icon = p.cyan("ℹ")
			}
			_, _ = fmt.Fprintf(&buf, "  %s %s\n", icon, p.bold(sanitize.Terminal(ins.Title)))
			_, _ = fmt.Fprintf(&buf, "      %s\n", p.dim(sanitize.Terminal(ins.Detail)))
			if ins.Action != "" {
				_, _ = fmt.Fprintf(&buf, "      %s %s\n", p.cyan("→"), sanitize.Terminal(ins.Action))
			}
		}
	}

	_, _ = fmt.Fprintln(&buf)
	return buf.Bytes()
}

func writeMetricsSection(buf *bytes.Buffer, p palette, title string) {
	_, _ = fmt.Fprintf(buf, "\n%s %s\n", p.cyan("▸"), p.bold(title))
	_, _ = fmt.Fprintf(buf, "%s\n", p.dim(strings.Repeat("─", 64)))
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
