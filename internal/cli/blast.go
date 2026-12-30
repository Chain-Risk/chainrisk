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
	"strings"

	"github.com/Chain-Risk/chainrisk/internal/format"
	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sanitize"
	"github.com/Chain-Risk/chainrisk/internal/vuln"
)

type blastJSON struct {
	SchemaVersion string             `json:"schemaVersion"`
	Command       string             `json:"command"`
	Scope         graph.Scope        `json:"scope"`
	Result        *graph.BlastResult `json:"result"`
	Vulns         *vuln.Report       `json:"vulns,omitempty"`
	PolicyFailed  bool               `json:"policyFailed"`
}

// RunBlast parses an SBOM file (or stdin when file is "-"), resolves target
// unambiguously, computes bounded blast radius, renders output, and returns
// ErrPolicyFailed when --fail-on-impact or --fail-on-vuln-impact threshold is met (>= N).
func RunBlast(file string, target string, stdin io.Reader, stdout, stderr io.Writer, opts Options) error {
	waivers, err := applyPolicy(&opts, stderr)
	if err != nil {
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

	targetID, err := g.ResolveTarget(target)
	if err != nil {
		return wrapSanitizedErr(err)
	}

	vulns, err := loadVulns(opts, g, stderr)
	if err != nil {
		return err
	}

	blastOpts := graph.BlastOptions{
		MaxDepth: opts.MaxDepth,
		MaxNodes: opts.MaxNodes,
		Timeout:  opts.Timeout,
	}
	res, err := g.BlastRadius(context.Background(), targetID, blastOpts)
	if err != nil {
		return wrapSanitizedErr(err)
	}

	if opts.Score {
		scoreIn := graph.ScoreInput{DepthDecay: opts.DepthDecay}
		intel, ierr := loadIntel(opts)
		if ierr != nil {
			return ierr
		}
		if vulns != nil {
			if vs, ok := vulns.ByPackageID[res.TargetID]; ok {
				scoreIn.MaxSeverity = vs.MaxSeverity
				scoreIn.VulnCount = vs.Count
				if intel != nil {
					scoreIn.MaxEPSS, scoreIn.InKEV = intel.Lookup(vs.Findings)
				}
			} else if vulns.SuppressedByPackageID[res.TargetID] {
				scoreIn.SuppressedByVEX = true
			}
		}
		res.RiskScore = g.ComputeRiskScore(res, scoreIn)
	}

	targetKey := graph.CanonicalPackageKey(res.Target)
	_, waived := waivers[targetKey]
	if !waived {
		_, waived = waivers[targetID]
	}

	policyFailed := opts.HasFailOnImpact && res.TotalDownstream >= opts.FailOnImpact && !waived
	vulnFailed := false
	if opts.HasFailOnVulnImpact && vulns != nil && !waived {
		if _, has := vulns.ByPackageID[targetID]; has && res.TotalDownstream >= opts.FailOnVulnImpact {
			vulnFailed = true
			policyFailed = true
		}
	}

	var out []byte
	switch fmtType {
	case format.FormatJSON:
		out, err = format.MarshalJSON(blastJSON{
			SchemaVersion: format.SchemaVersion,
			Command:       "blast",
			Scope:         g.Diagnostics.Scope,
			Result:        res,
			Vulns:         vulns,
			PolicyFailed:  policyFailed,
		})
	case format.FormatSARIF:
		out, err = format.BlastSARIF(opts.ToolVersion, file, g, res, policyFailed)
	case format.FormatMermaid:
		out = []byte(format.BlastMermaid(g, res, opts.MaxDiagramNodes))
	case format.FormatMarkdown:
		out = []byte(format.BlastMarkdown(g, res, policyFailed))
	case format.FormatDOT:
		out = []byte(format.BlastDOT(g, res, opts.MaxDiagramNodes))
	default:
		var buf bytes.Buffer
		WriteHeader(&buf, "BLAST RADIUS", "🚨", opts)
		_, _ = fmt.Fprintf(&buf, "Target: %s\n", sanitize.Terminal(g.DisplayLabel(res.TargetID)))
		_, _ = fmt.Fprintf(&buf, "Scope: %s\n", sanitize.Terminal(string(g.Diagnostics.Scope)))
		if vulns != nil {
			if vs, ok := vulns.ByPackageID[res.TargetID]; ok {
				_, _ = fmt.Fprintf(&buf, "Known Vulnerabilities on Target: %d (max severity: %s)\n", vs.Count, sanitize.Terminal(vs.MaxSeverity))
			} else if vulns.SuppressedByPackageID[res.TargetID] {
				_, _ = fmt.Fprintln(&buf, "Known Vulnerabilities on Target: suppressed by OpenVEX")
			}
		}
		if res.RiskScore != nil {
			rs := res.RiskScore
			bar := renderBar(rs.Score, 100, 18)
			p := newPalette(opts.NoColor)
			_, _ = fmt.Fprintf(&buf, "Reachability Risk: %s %s %s\n",
				p.riskColor(rs.Level, bar),
				p.bold(fmt.Sprintf("%.1f/100", rs.Score)),
				p.riskColor(rs.Level, rs.Level))
			_, _ = fmt.Fprintf(&buf, "  factors: weightedImpact=%.2f (decay=%.2f, avgLink=%.2f) · severity=%.2f",
				rs.WeightedImpact, rs.DepthDecay, rs.AvgLinkWeight, rs.SeverityFactor)
			if rs.EPSSScore > 0 {
				_, _ = fmt.Fprintf(&buf, " · epss=%.3f", rs.EPSSScore)
			}
			if rs.InKEV {
				_, _ = fmt.Fprint(&buf, " · CISA KEV")
			}
			if rs.SuppressedByVEX {
				_, _ = fmt.Fprint(&buf, " · OpenVEX suppressed")
			}
			_, _ = fmt.Fprintln(&buf)
		}
		_, _ = fmt.Fprintln(&buf)

		WriteSection(&buf, "Affected Downstream Components:", "📦", opts)
		for _, entry := range res.Impacted {
			kind := "transitive"
			if entry.Direct {
				kind = "direct"
			}
			_, _ = fmt.Fprintf(&buf, "  • [depth %d, %s] %s\n", entry.Depth, kind, sanitize.Terminal(g.DisplayLabel(entry.SPDXID)))
			if opts.ShowPaths && len(entry.ShortestPath) > 0 {
				safePath := make([]string, len(entry.ShortestPath))
				for i, p := range entry.ShortestPath {
					safePath[i] = sanitize.Terminal(p)
				}
				_, _ = fmt.Fprintf(&buf, "      path: %s\n", strings.Join(safePath, " → "))
			}
		}

		_, _ = fmt.Fprintln(&buf)
		_, _ = fmt.Fprintf(&buf, "Direct Impact: %d\n", res.DirectCount)
		_, _ = fmt.Fprintf(&buf, "Transitive Impact: %d\n", res.TransitiveCount)
		_, _ = fmt.Fprintf(&buf, "Total Downstream Impact: %d (excludes target)\n", res.TotalDownstream)
		out = buf.Bytes()
	}
	if err != nil {
		return wrapSanitizedErr(err)
	}
	if err := writeOutput(stdout, out, opts); err != nil {
		return err
	}

	if vulnFailed {
		return wrapSanitizedErr(fmt.Errorf("%w: vulnerable target downstream impact %d >= threshold %d",
			ErrPolicyFailed, res.TotalDownstream, opts.FailOnVulnImpact))
	}
	if policyFailed {
		return wrapSanitizedErr(fmt.Errorf("%w: total downstream impact %d >= threshold %d",
			ErrPolicyFailed, res.TotalDownstream, opts.FailOnImpact))
	}
	return nil
}
