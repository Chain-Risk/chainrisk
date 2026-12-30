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
	"strings"

	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sanitize"
)

func mdCell(s string) string {
	clean := sanitize.Terminal(s)
	clean = strings.ReplaceAll(clean, "|", "\\|")
	clean = strings.ReplaceAll(clean, "`", "'")
	return clean
}

// InspectMarkdown renders SBOM diagnostics as a Markdown summary table.
func InspectMarkdown(d graph.GraphDiagnostics) string {
	var b strings.Builder
	b.WriteString("### ChainRisk SBOM Summary\n\n")
	b.WriteString("| Metric | Value |\n| :--- | ---: |\n")
	spec := d.SpecVersion
	if spec == "" {
		spec = "unspecified"
	}
	_, _ = fmt.Fprintf(&b, "| Format / Spec | `%s` / `%s` |\n", mdCell(string(d.Format)), mdCell(spec))
	_, _ = fmt.Fprintf(&b, "| Scope | `%s` |\n", mdCell(string(d.Scope)))
	_, _ = fmt.Fprintf(&b, "| Packages | %d |\n", d.PackageCount)
	_, _ = fmt.Fprintf(&b, "| PURL Coverage | %d/%d (%.1f%%) |\n", d.WithPURL, d.PackageCount, d.PURLCoveragePct)
	_, _ = fmt.Fprintf(&b, "| Roots | %d |\n", len(d.RootIDs))
	_, _ = fmt.Fprintf(&b, "| Cycles (SCCs) | %d |\n", d.CycleCount)
	_, _ = fmt.Fprintf(&b, "| Dangling Refs | %d |\n", d.DanglingRefs)
	return b.String()
}

// BlastMarkdown renders blast-radius results as a Markdown PR summary.
func BlastMarkdown(g *graph.Graph, res *graph.BlastResult, policyFailed bool) string {
	var b strings.Builder
	status := "PASS"
	if policyFailed {
		status = "FAIL"
	}
	_, _ = fmt.Fprintf(&b, "### ChainRisk Blast Radius (%s)\n\n", status)
	_, _ = fmt.Fprintf(&b, "- **Target:** `%s`\n", mdCell(g.DisplayLabel(res.TargetID)))
	_, _ = fmt.Fprintf(&b, "- **Scope:** `%s`\n", mdCell(string(g.Diagnostics.Scope)))
	_, _ = fmt.Fprintf(&b, "- **Downstream Impact:** %d (direct: %d, transitive: %d)\n", res.TotalDownstream, res.DirectCount, res.TransitiveCount)
	if res.RiskScore != nil {
		rs := res.RiskScore
		vex := ""
		if rs.SuppressedByVEX {
			vex = " (OpenVEX suppressed)"
		}
		_, _ = fmt.Fprintf(&b, "- **Reachability Risk Score:** **%.1f/100** (`%s`)%s — weightedImpact=%.2f, decay=%.2f, avgLink=%.2f, severity=%.2f\n",
			rs.Score, mdCell(rs.Level), vex, rs.WeightedImpact, rs.DepthDecay, rs.AvgLinkWeight, rs.SeverityFactor)
	}
	b.WriteByte('\n')
	if len(res.Impacted) > 0 {
		b.WriteString("| Depth | Kind | Component |\n| ---: | :--- | :--- |\n")
		for _, e := range res.Impacted {
			kind := "transitive"
			if e.Direct {
				kind = "direct"
			}
			_, _ = fmt.Fprintf(&b, "| %d | %s | `%s` |\n", e.Depth, kind, mdCell(g.DisplayLabel(e.SPDXID)))
		}
	}
	return b.String()
}

// ChokepointsMarkdown renders chokepoint rankings as a Markdown table.
func ChokepointsMarkdown(g *graph.Graph, scope graph.Scope, cps []graph.Chokepoint) string {
	var b strings.Builder
	b.WriteString("### ChainRisk Top Chokepoints\n\n")
	_, _ = fmt.Fprintf(&b, "Scope: `%s`\n\n", mdCell(string(scope)))
	b.WriteString("| Rank | Package | Downstream | Direct | Transitive |\n| ---: | :--- | ---: | ---: | ---: |\n")
	for i, cp := range cps {
		_, _ = fmt.Fprintf(&b, "| %d | `%s` | %d | %d | %d |\n", i+1, mdCell(g.DisplayLabel(cp.SPDXID)), cp.TotalDownstream, cp.DirectCount, cp.TransitiveCount)
	}
	return b.String()
}

// MetricsMarkdown renders developer metrics and insights as Markdown tables.
func MetricsMarkdown(m *graph.GraphMetrics) string {
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "### ChainRisk Developer Metrics (Health: %s — %d/100)\n\n", mdCell(m.HealthGrade), m.HealthScore)
	b.WriteString("| Metric | Value |\n| :--- | ---: |\n")
	_, _ = fmt.Fprintf(&b, "| Scope | `%s` |\n", mdCell(string(m.Scope)))
	_, _ = fmt.Fprintf(&b, "| Packages / Edges | %d / %d |\n", m.PackageCount, m.EdgeCount)
	_, _ = fmt.Fprintf(&b, "| Roots / Orphans | %d / %d |\n", m.RootCount, m.OrphanCount)
	_, _ = fmt.Fprintf(&b, "| Direct / Transitive | %d / %d |\n", m.DirectDepCount, m.TransitiveDepCount)
	_, _ = fmt.Fprintf(&b, "| Max / Avg Depth | %d / %.2f |\n", m.MaxDepth, m.AvgDepth)
	_, _ = fmt.Fprintf(&b, "| Amplification Ratio | %.2fx |\n", m.AmplificationRatio)
	_, _ = fmt.Fprintf(&b, "| PURL / Version Coverage | %.1f%% / %.1f%% |\n", m.PURLCoveragePct, m.VersionCoveragePct)
	_, _ = fmt.Fprintf(&b, "| Cycles (SCCs) / Dangling | %d / %d |\n", m.CycleCount, m.DanglingRefs)
	if len(m.Ecosystems) > 0 {
		b.WriteString("\n#### Ecosystems\n\n| Ecosystem | Count | Share |\n| :--- | ---: | ---: |\n")
		for _, eco := range m.Ecosystems {
			_, _ = fmt.Fprintf(&b, "| `%s` | %d | %.1f%% |\n", mdCell(eco.Name), eco.Count, eco.Pct)
		}
	}
	if len(m.Licenses) > 0 {
		_, _ = fmt.Fprintf(&b, "\n#### Licenses (Coverage: %.1f%%, Copyleft: %d)\n\n| License | Count | Share |\n| :--- | ---: | ---: |\n", m.LicenseCoveragePct, m.CopyleftCount)
		for _, lic := range m.Licenses {
			_, _ = fmt.Fprintf(&b, "| `%s` | %d | %.1f%% |\n", mdCell(lic.Name), lic.Count, lic.Pct)
		}
	}
	if m.Vulns != nil {
		_, _ = fmt.Fprintf(&b, "\n#### Vulnerability Exposure\n\n- **Overall Risk:** **%.1f/100** (`%s`)\n- **Findings:** %d (matched packages: %d, reachable: %d, VEX suppressed: %d)\n",
			m.Vulns.OverallRiskScore, mdCell(m.Vulns.OverallRiskLevel), m.Vulns.TotalFindings, m.Vulns.MatchedPackages, m.Vulns.ReachablePackages, m.Vulns.SuppressedByVEX)
	}
	if len(m.Insights) > 0 {
		b.WriteString("\n#### Developer Insights\n\n")
		for _, ins := range m.Insights {
			_, _ = fmt.Fprintf(&b, "- **[%s] %s:** %s", strings.ToUpper(mdCell(ins.Level)), mdCell(ins.Title), mdCell(ins.Detail))
			if ins.Action != "" {
				_, _ = fmt.Fprintf(&b, " _Next:_ %s", mdCell(ins.Action))
			}
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// DiffMarkdown renders SBOM diff results as a Markdown PR comment.
func DiffMarkdown(res *graph.DiffResult, policyFailed bool) string {
	var b strings.Builder
	status := "PASS"
	if policyFailed {
		status = "FAIL"
	}
	_, _ = fmt.Fprintf(&b, "### ChainRisk SBOM Diff (%s)\n\n", status)
	_, _ = fmt.Fprintf(&b, "| Added | Removed | Changed | New High-Impact |\n| ---: | ---: | ---: | ---: |\n| %d | %d | %d | %d |\n",
		len(res.Added), len(res.Removed), len(res.Changed), len(res.NewHighImpact))
	if len(res.Added) > 0 {
		b.WriteString("\n#### Added\n\n| Package | Version | Impact |\n| :--- | :--- | ---: |\n")
		for _, e := range res.Added {
			_, _ = fmt.Fprintf(&b, "| `%s` | `%s` | %d |\n", mdCell(e.Key), mdCell(e.NewVersion), e.NewImpact)
		}
	}
	if len(res.Changed) > 0 {
		b.WriteString("\n#### Changed\n\n| Package | Version | Impact | Delta |\n| :--- | :--- | ---: | ---: |\n")
		for _, e := range res.Changed {
			ver := mdCell(e.OldVersion) + " -> " + mdCell(e.NewVersion)
			if e.OldVersion == e.NewVersion {
				ver = mdCell(e.NewVersion)
			}
			_, _ = fmt.Fprintf(&b, "| `%s` | `%s` | %d -> %d | %+d |\n", mdCell(e.Key), ver, e.OldImpact, e.NewImpact, e.DeltaImpact)
		}
		for _, e := range res.Changed {
			if len(e.NewlyImpacted) > 0 || len(e.NoLongerImpacted) > 0 {
				_, _ = fmt.Fprintf(&b, "\n**Impact delta for `%s`:** ", mdCell(e.Key))
				if len(e.NewlyImpacted) > 0 {
					_, _ = fmt.Fprintf(&b, "+%d newly impacted (`%s`)", len(e.NewlyImpacted), mdCell(strings.Join(e.NewlyImpacted, ", ")))
				}
				if len(e.NewlyImpacted) > 0 && len(e.NoLongerImpacted) > 0 {
					b.WriteString(", ")
				}
				if len(e.NoLongerImpacted) > 0 {
					_, _ = fmt.Fprintf(&b, "-%d no longer impacted (`%s`)", len(e.NoLongerImpacted), mdCell(strings.Join(e.NoLongerImpacted, ", ")))
				}
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}
