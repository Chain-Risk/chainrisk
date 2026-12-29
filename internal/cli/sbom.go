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
	"fmt"
	"io"

	"github.com/Chain-Risk/chainrisk/internal/format"
	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sanitize"
)

type inspectJSON struct {
	SchemaVersion string                 `json:"schemaVersion"`
	Command       string                 `json:"command"`
	Diagnostics   graph.GraphDiagnostics `json:"diagnostics"`
	Edges         []inspectEdge          `json:"edges"`
}

type inspectEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// RunSBOMInfo parses an SBOM file (or stdin when file is "-"), builds the
// scoped dependency graph, writes diagnostics warnings to stderr, and renders
// output in text, json, sarif, mermaid, markdown, or dot format.
func RunSBOMInfo(file string, stdin io.Reader, stdout, stderr io.Writer, opts Options) error {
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

	var out []byte
	switch fmtType {
	case format.FormatJSON:
		edges := make([]inspectEdge, 0)
		for _, node := range g.SortedIDs() {
			for _, n := range g.Adjacency[node] {
				edges = append(edges, inspectEdge{From: node, To: n})
			}
		}
		out, err = format.MarshalJSON(inspectJSON{
			SchemaVersion: format.SchemaVersion,
			Command:       "inspect",
			Diagnostics:   g.Diagnostics,
			Edges:         edges,
		})
	case format.FormatSARIF:
		out, err = format.InspectSARIF(opts.ToolVersion, file, g.Diagnostics)
	case format.FormatMermaid:
		out = []byte(format.GraphMermaid(g, opts.MaxDiagramNodes))
	case format.FormatMarkdown:
		out = []byte(format.InspectMarkdown(g.Diagnostics))
	case format.FormatDOT:
		out = []byte(format.GraphDOT(g, opts.MaxDiagramNodes))
	default:
		var buf bytes.Buffer
		d := g.Diagnostics
		WriteHeader(&buf, "SBOM INFO", "📊", opts)
		spec := d.SpecVersion
		if spec == "" {
			spec = "unspecified"
		}
		_, _ = fmt.Fprintf(&buf, "Spec Version: %s\n", sanitize.Terminal(spec))
		_, _ = fmt.Fprintf(&buf, "Scope: %s\n", sanitize.Terminal(string(d.Scope)))
		_, _ = fmt.Fprintf(&buf, "Total Packages: %d\n", d.PackageCount)
		_, _ = fmt.Fprintf(&buf, "PURL Coverage: %d/%d (%.1f%%)\n", d.WithPURL, d.PackageCount, d.PURLCoveragePct)
		_, _ = fmt.Fprintf(&buf, "Root Packages: %d\n", len(d.RootIDs))
		_, _ = fmt.Fprintf(&buf, "Cycles (SCCs): %d\n", d.CycleCount)
		_, _ = fmt.Fprintf(&buf, "Link Edges (STATIC/DYNAMIC_LINK): %d\n", d.LinkEdges)
		_, _ = fmt.Fprintf(&buf, "Dangling Refs: %d (NOASSERTION=%d, NONE=%d, External=%d, Unknown=%d)\n",
			d.DanglingRefs, d.DanglingNoAssertion, d.DanglingNone, d.DanglingExternal, d.DanglingUnknown)
		if len(d.IncludedByType) > 0 {
			_, _ = fmt.Fprintln(&buf, "\nIncluded Relationships:")
			for _, k := range sortedMapKeys(d.IncludedByType) {
				_, _ = fmt.Fprintf(&buf, "  • %s: %d\n", sanitize.Terminal(k), d.IncludedByType[k])
			}
		}
		if len(d.SkippedByType) > 0 {
			_, _ = fmt.Fprintln(&buf, "\nSkipped Relationships:")
			for _, k := range sortedMapKeys(d.SkippedByType) {
				_, _ = fmt.Fprintf(&buf, "  • %s: %d\n", sanitize.Terminal(k), d.SkippedByType[k])
			}
		}
		if len(d.RootIDs) > 0 {
			_, _ = fmt.Fprintln(&buf, "\nRoot Packages:")
			for _, id := range d.RootIDs {
				_, _ = fmt.Fprintf(&buf, "  • %s\n", sanitize.Terminal(g.DisplayLabel(id)))
			}
		}
		_, _ = fmt.Fprintln(&buf, "\nDependency Graph:")
		for _, node := range g.SortedIDs() {
			safeNode := sanitize.Terminal(g.DisplayLabel(node))
			for _, n := range g.Adjacency[node] {
				_, _ = fmt.Fprintf(&buf, "  • %s → %s\n", safeNode, sanitize.Terminal(g.DisplayLabel(n)))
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
