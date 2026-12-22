/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/
package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sanitize"
)

// RunBlast parses an SBOM file (or stdin when file is "-"), resolves target
// unambiguously, computes bounded blast radius, writes warnings to stderr, and
// returns ErrPolicyFailed when --fail-on-impact threshold is met (>= N).
func RunBlast(file string, target string, stdin io.Reader, stdout, stderr io.Writer, opts Options) error {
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

	writeWarnings(stderr, g.Diagnostics.Warnings)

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

	WriteHeader(stdout, "BLAST RADIUS", "🚨", opts)
	_, _ = fmt.Fprintf(stdout, "Target: %s\n", sanitize.Terminal(g.DisplayLabel(res.TargetID)))
	_, _ = fmt.Fprintf(stdout, "Scope: %s\n", sanitize.Terminal(string(g.Diagnostics.Scope)))
	_, _ = fmt.Fprintln(stdout)

	WriteSection(stdout, "Affected Downstream Components:", "📦", opts)
	for _, entry := range res.Impacted {
		kind := "transitive"
		if entry.Direct {
			kind = "direct"
		}
		_, _ = fmt.Fprintf(stdout, "  • [depth %d, %s] %s\n", entry.Depth, kind, sanitize.Terminal(g.DisplayLabel(entry.SPDXID)))
	}

	_, _ = fmt.Fprintln(stdout)
	_, _ = fmt.Fprintf(stdout, "Direct Impact: %d\n", res.DirectCount)
	_, _ = fmt.Fprintf(stdout, "Transitive Impact: %d\n", res.TransitiveCount)
	_, _ = fmt.Fprintf(stdout, "Total Downstream Impact: %d (excludes target)\n", res.TotalDownstream)

	if opts.HasFailOnImpact && res.TotalDownstream >= opts.FailOnImpact {
		return wrapSanitizedErr(fmt.Errorf("%w: total downstream impact %d >= threshold %d",
			ErrPolicyFailed, res.TotalDownstream, opts.FailOnImpact))
	}

	return nil
}
