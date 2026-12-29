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

	"github.com/Chain-Risk/chainrisk/internal/format"
	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sanitize"
)

type diffJSON struct {
	SchemaVersion string            `json:"schemaVersion"`
	Command       string            `json:"command"`
	Result        *graph.DiffResult `json:"result"`
	PolicyFailed  bool              `json:"policyFailed"`
}

// RunDiff compares downstream blast radius between baseFile and headFile
// ("-" is allowed on at most one side).
func RunDiff(baseFile, headFile string, stdin io.Reader, stdout, stderr io.Writer, opts Options) error {
	waivers, err := applyPolicy(&opts, stderr)
	if err != nil {
		return err
	}
	fmtType, err := opts.formatType()
	if err != nil {
		return wrapSanitizedErr(err)
	}
	baseDoc, err := loadSBOM(baseFile, stdin, opts)
	if err != nil {
		return wrapParseErr(baseFile, err)
	}
	headDoc, err := loadSBOM(headFile, stdin, opts)
	if err != nil {
		return wrapParseErr(headFile, err)
	}
	buildOpts, err := opts.buildOptions()
	if err != nil {
		return wrapSanitizedErr(err)
	}
	baseGraph, err := graph.BuildGraph(baseDoc, buildOpts)
	if err != nil {
		return wrapSanitizedErr(err)
	}
	headGraph, err := graph.BuildGraph(headDoc, buildOpts)
	if err != nil {
		return wrapSanitizedErr(err)
	}

	threshold := 0
	if opts.HasFailOnNewHighImpact {
		threshold = opts.FailOnNewHighImpact
	}
	res, err := graph.DiffGraphs(context.Background(), baseGraph, headGraph, graph.BlastOptions{
		MaxDepth: opts.MaxDepth,
		MaxNodes: opts.MaxNodes,
		Timeout:  opts.Timeout,
	}, threshold)
	if err != nil {
		return wrapSanitizedErr(err)
	}

	if len(waivers) > 0 && len(res.NewHighImpact) > 0 {
		filtered := res.NewHighImpact[:0]
		for _, e := range res.NewHighImpact {
			if _, waived := waivers[e.Key]; waived {
				continue
			}
			if _, waived := waivers[e.SPDXID]; waived {
				continue
			}
			filtered = append(filtered, e)
		}
		res.NewHighImpact = filtered
	}

	writeWarnings(stderr, res.Warnings, opts.Quiet)

	policyFailed := opts.HasFailOnNewHighImpact && len(res.NewHighImpact) > 0

	var out []byte
	switch fmtType {
	case format.FormatJSON:
		out, err = format.MarshalJSON(diffJSON{
			SchemaVersion: format.SchemaVersion,
			Command:       "diff",
			Result:        res,
			PolicyFailed:  policyFailed,
		})
	case format.FormatSARIF:
		out, err = format.DiffSARIF(opts.ToolVersion, headFile, res)
	case format.FormatMermaid:
		out = []byte(format.DiffMermaid(res, opts.MaxDiagramNodes))
	case format.FormatMarkdown:
		out = []byte(format.DiffMarkdown(res, policyFailed))
	case format.FormatDOT:
		out = []byte(format.GraphDOT(headGraph, opts.MaxDiagramNodes))
	default:
		var buf bytes.Buffer
		WriteHeader(&buf, "SBOM DIFF", "🔀", opts)
		_, _ = fmt.Fprintf(&buf, "Scope: %s\n", sanitize.Terminal(string(res.Scope)))
		_, _ = fmt.Fprintf(&buf, "Added: %d | Removed: %d | Changed: %d | New High-Impact: %d\n",
			len(res.Added), len(res.Removed), len(res.Changed), len(res.NewHighImpact))
		if len(res.Added) > 0 {
			_, _ = fmt.Fprintln(&buf, "\nAdded:")
			for _, e := range res.Added {
				_, _ = fmt.Fprintf(&buf, "  + %s (impact: %d)\n", sanitize.Terminal(e.Key), e.NewImpact)
			}
		}
		if len(res.Removed) > 0 {
			_, _ = fmt.Fprintln(&buf, "\nRemoved:")
			for _, e := range res.Removed {
				_, _ = fmt.Fprintf(&buf, "  - %s (old impact: %d)\n", sanitize.Terminal(e.Key), e.OldImpact)
			}
		}
		if len(res.Changed) > 0 {
			_, _ = fmt.Fprintln(&buf, "\nChanged:")
			for _, e := range res.Changed {
				if e.OldVersion != e.NewVersion {
					_, _ = fmt.Fprintf(&buf, "  ~ %s (%s → %s, impact: %d → %d, delta %+d)\n",
						sanitize.Terminal(e.Key), sanitize.Terminal(e.OldVersion), sanitize.Terminal(e.NewVersion),
						e.OldImpact, e.NewImpact, e.DeltaImpact)
				} else {
					_, _ = fmt.Fprintf(&buf, "  ~ %s (%d → %d, delta %+d)\n",
						sanitize.Terminal(e.Key), e.OldImpact, e.NewImpact, e.DeltaImpact)
				}
				for _, n := range e.NewlyImpacted {
					_, _ = fmt.Fprintf(&buf, "      + impacted: %s\n", sanitize.Terminal(n))
				}
				for _, r := range e.NoLongerImpacted {
					_, _ = fmt.Fprintf(&buf, "      - impacted: %s\n", sanitize.Terminal(r))
				}
			}
		}
		out = buf.Bytes()
	}
	if err != nil {
		return wrapSanitizedErr(err)
	}
	if err := writeOutput(stdout, out, opts); err != nil {
		return err
	}
	if policyFailed {
		return wrapSanitizedErr(fmt.Errorf("%w: %d new or increased high-impact package(s) >= threshold %d",
			ErrPolicyFailed, len(res.NewHighImpact), opts.FailOnNewHighImpact))
	}
	return nil
}
