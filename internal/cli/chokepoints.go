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

type chokepointsJSON struct {
	SchemaVersion string             `json:"schemaVersion"`
	Command       string             `json:"command"`
	Scope         graph.Scope        `json:"scope"`
	Top           int                `json:"top"`
	Chokepoints   []graph.Chokepoint `json:"chokepoints"`
}

// RunChokepoints ranks packages by downstream blast radius.
func RunChokepoints(file string, stdin io.Reader, stdout, stderr io.Writer, opts Options) error {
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

	top := opts.Top
	if top <= 0 {
		top = 10
	}
	cps, err := g.Chokepoints(context.Background(), top, graph.BlastOptions{
		MaxDepth: opts.MaxDepth,
		MaxNodes: opts.MaxNodes,
		Timeout:  opts.Timeout,
	})
	if err != nil {
		return wrapSanitizedErr(err)
	}

	var out []byte
	switch fmtType {
	case format.FormatJSON:
		out, err = format.MarshalJSON(chokepointsJSON{
			SchemaVersion: format.SchemaVersion,
			Command:       "chokepoints",
			Scope:         g.Diagnostics.Scope,
			Top:           top,
			Chokepoints:   cps,
		})
	case format.FormatSARIF:
		out, err = format.ChokepointsSARIF(opts.ToolVersion, file, g, cps)
	case format.FormatMermaid:
		out = []byte(format.ChokepointsMermaid(g, cps, opts.MaxDiagramNodes))
	default:
		var buf bytes.Buffer
		WriteHeader(&buf, "CHOKEPOINTS", "🧭", opts)
		_, _ = fmt.Fprintf(&buf, "Scope: %s (top %d)\n\n", sanitize.Terminal(string(g.Diagnostics.Scope)), top)
		for i, cp := range cps {
			_, _ = fmt.Fprintf(&buf, "  %d. %s — downstream: %d (direct: %d, transitive: %d)\n",
				i+1, sanitize.Terminal(g.DisplayLabel(cp.SPDXID)),
				cp.TotalDownstream, cp.DirectCount, cp.TransitiveCount)
		}
		out = buf.Bytes()
	}
	if err != nil {
		return wrapSanitizedErr(err)
	}
	return writeOutput(stdout, out, opts)
}
