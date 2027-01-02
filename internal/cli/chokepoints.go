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
	"github.com/Chain-Risk/chainrisk/internal/vuln"
)

type chokepointsJSON struct {
	SchemaVersion string             `json:"schemaVersion"`
	Command       string             `json:"command"`
	Scope         graph.Scope        `json:"scope"`
	Top           int                `json:"top"`
	Chokepoints   []graph.Chokepoint `json:"chokepoints"`
	Vulns         *vuln.Report       `json:"vulns,omitempty"`
}

// RunChokepoints ranks packages by downstream blast radius.
func RunChokepoints(file string, stdin io.Reader, stdout, stderr io.Writer, opts Options) error {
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

	vulns, err := loadVulns(opts, g, stderr)
	if err != nil {
		return err
	}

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

	var vulnBreach *graph.Chokepoint
	if opts.HasFailOnVulnImpact && vulns != nil {
		for i := range cps {
			cp := &cps[i]
			pkg := g.Packages[cp.SPDXID]
			if _, waived := waivers[graph.CanonicalPackageKey(pkg)]; waived {
				continue
			}
			if _, waived := waivers[cp.SPDXID]; waived {
				continue
			}
			if _, has := vulns.ByPackageID[cp.SPDXID]; has && cp.TotalDownstream >= opts.FailOnVulnImpact {
				vulnBreach = cp
				break
			}
		}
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
			Vulns:         vulns,
		})
	case format.FormatSARIF:
		out, err = format.ChokepointsSARIF(opts.ToolVersion, file, g, cps)
	case format.FormatMermaid:
		out = []byte(format.ChokepointsMermaid(g, cps, opts.MaxDiagramNodes))
	case format.FormatMarkdown:
		out = []byte(format.ChokepointsMarkdown(g, g.Diagnostics.Scope, cps))
	case format.FormatDOT:
		out = []byte(format.GraphDOT(g, opts.MaxDiagramNodes))
	default:
		var buf bytes.Buffer
		WriteHeader(&buf, "CHOKEPOINTS", "🧭", opts)
		_, _ = fmt.Fprintf(&buf, "Scope: %s (top %d)\n\n", sanitize.Terminal(string(g.Diagnostics.Scope)), top)
		for i, cp := range cps {
			extra := ""
			if vulns != nil {
				if vs, ok := vulns.ByPackageID[cp.SPDXID]; ok {
					extra = fmt.Sprintf(" [vulns: %d, max: %s]", vs.Count, sanitize.Terminal(vs.MaxSeverity))
				}
			}
			_, _ = fmt.Fprintf(&buf, "  %d. %s — downstream: %d (direct: %d, transitive: %d)%s\n",
				i+1, sanitize.Terminal(g.DisplayLabel(cp.SPDXID)),
				cp.TotalDownstream, cp.DirectCount, cp.TransitiveCount, extra)
		}
		out = buf.Bytes()
	}
	if err != nil {
		return wrapSanitizedErr(err)
	}
	if err := writeOutput(stdout, out, opts); err != nil {
		return err
	}
	if vulnBreach != nil {
		return wrapSanitizedErr(fmt.Errorf("%w: vulnerable chokepoint %s downstream impact %d >= threshold %d",
			ErrPolicyFailed, vulnBreach.SPDXID, vulnBreach.TotalDownstream, opts.FailOnVulnImpact))
	}
	return nil
}
