/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/
package cli

import (
	"fmt"
	"io"

	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sanitize"
)

// RunSBOMInfo parses an SBOM file (or stdin when file is "-"), builds the
// scoped dependency graph, writes diagnostics warnings to stderr, and prints
// completeness metrics and sorted edges to stdout.
func RunSBOMInfo(file string, stdin io.Reader, stdout, stderr io.Writer, opts Options) error {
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

	d := g.Diagnostics
	WriteHeader(stdout, "SBOM INFO", "📊", opts)

	spec := d.SpecVersion
	if spec == "" {
		spec = "unspecified"
	}
	_, _ = fmt.Fprintf(stdout, "Spec Version: %s\n", sanitize.Terminal(spec))
	_, _ = fmt.Fprintf(stdout, "Scope: %s\n", sanitize.Terminal(string(d.Scope)))
	_, _ = fmt.Fprintf(stdout, "Total Packages: %d\n", d.PackageCount)
	_, _ = fmt.Fprintf(stdout, "PURL Coverage: %d/%d (%.1f%%)\n", d.WithPURL, d.PackageCount, d.PURLCoveragePct)
	_, _ = fmt.Fprintf(stdout, "Root Packages: %d\n", len(d.RootIDs))
	_, _ = fmt.Fprintf(stdout, "Cycles (SCCs): %d\n", d.CycleCount)
	_, _ = fmt.Fprintf(stdout, "Link Edges (STATIC/DYNAMIC_LINK): %d\n", d.LinkEdges)
	_, _ = fmt.Fprintf(stdout, "Dangling Refs: %d (NOASSERTION=%d, NONE=%d, External=%d, Unknown=%d)\n",
		d.DanglingRefs, d.DanglingNoAssertion, d.DanglingNone, d.DanglingExternal, d.DanglingUnknown)

	if len(d.IncludedByType) > 0 {
		_, _ = fmt.Fprintln(stdout, "\nIncluded Relationships:")
		for _, k := range sortedMapKeys(d.IncludedByType) {
			_, _ = fmt.Fprintf(stdout, "  • %s: %d\n", sanitize.Terminal(k), d.IncludedByType[k])
		}
	}
	if len(d.SkippedByType) > 0 {
		_, _ = fmt.Fprintln(stdout, "\nSkipped Relationships:")
		for _, k := range sortedMapKeys(d.SkippedByType) {
			_, _ = fmt.Fprintf(stdout, "  • %s: %d\n", sanitize.Terminal(k), d.SkippedByType[k])
		}
	}

	if len(d.RootIDs) > 0 {
		_, _ = fmt.Fprintln(stdout, "\nRoot Packages:")
		for _, id := range d.RootIDs {
			_, _ = fmt.Fprintf(stdout, "  • %s\n", sanitize.Terminal(g.DisplayLabel(id)))
		}
	}

	_, _ = fmt.Fprintln(stdout, "\nDependency Graph:")
	for _, node := range g.SortedIDs() {
		safeNode := sanitize.Terminal(g.DisplayLabel(node))
		for _, n := range g.Adjacency[node] {
			_, _ = fmt.Fprintf(stdout, "  • %s → %s\n", safeNode, sanitize.Terminal(g.DisplayLabel(n)))
		}
	}

	return nil
}
