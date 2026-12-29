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
)

type blastJSON struct {
	SchemaVersion string             `json:"schemaVersion"`
	Command       string             `json:"command"`
	Scope         graph.Scope        `json:"scope"`
	Result        *graph.BlastResult `json:"result"`
	PolicyFailed  bool               `json:"policyFailed"`
}

// RunBlast parses an SBOM file (or stdin when file is "-"), resolves target
// unambiguously, computes bounded blast radius, renders text/json/sarif/mermaid,
// and returns ErrPolicyFailed when --fail-on-impact threshold is met (>= N).
func RunBlast(file string, target string, stdin io.Reader, stdout, stderr io.Writer, opts Options) error {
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

	blastOpts := graph.BlastOptions{
		MaxDepth: opts.MaxDepth,
		MaxNodes: opts.MaxNodes,
		Timeout:  opts.Timeout,
	}
	res, err := g.BlastRadius(context.Background(), targetID, blastOpts)
	if err != nil {
		return wrapSanitizedErr(err)
	}

	policyFailed := opts.HasFailOnImpact && res.TotalDownstream >= opts.FailOnImpact

	var out []byte
	switch fmtType {
	case format.FormatJSON:
		out, err = format.MarshalJSON(blastJSON{
			SchemaVersion: format.SchemaVersion,
			Command:       "blast",
			Scope:         g.Diagnostics.Scope,
			Result:        res,
			PolicyFailed:  policyFailed,
		})
	case format.FormatSARIF:
		out, err = format.BlastSARIF(opts.ToolVersion, file, g, res, policyFailed)
	case format.FormatMermaid:
		out = []byte(format.BlastMermaid(g, res, opts.MaxDiagramNodes))
	default:
		var buf bytes.Buffer
		WriteHeader(&buf, "BLAST RADIUS", "🚨", opts)
		_, _ = fmt.Fprintf(&buf, "Target: %s\n", sanitize.Terminal(g.DisplayLabel(res.TargetID)))
		_, _ = fmt.Fprintf(&buf, "Scope: %s\n", sanitize.Terminal(string(g.Diagnostics.Scope)))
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

	if policyFailed {
		return wrapSanitizedErr(fmt.Errorf("%w: total downstream impact %d >= threshold %d",
			ErrPolicyFailed, res.TotalDownstream, opts.FailOnImpact))
	}
	return nil
}
