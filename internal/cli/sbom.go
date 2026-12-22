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
	"sort"

	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sanitize"
)

/*TO DO SPDX incorporation along with jsongold*/

// RunSBOMInfo parses an SBOM file (or stdin when file is "-") and prints
// package count and dependency edges to stdout.
func RunSBOMInfo(file string, stdin io.Reader, stdout, stderr io.Writer, opts Options) error {
	_ = stderr
	result, err := loadSBOM(file, stdin, opts)
	if err != nil {
		return wrapParseErr(file, err)
	}

	WriteHeader(stdout, "SBOM INFO", "📊", opts)

	_, _ = fmt.Fprintln(stdout, "📦 Total Packages:", len(result.Packages))

	g := graph.BuildGraph(result)

	// Sort nodes
	var nodes []string
	for node := range g.Adjacency {
		nodes = append(nodes, node)
	}
	sort.Strings(nodes)

	_, _ = fmt.Fprintln(stdout, "\n🔗 Dependency Graph:")

	for _, node := range nodes {
		safeNode := sanitize.Terminal(node)
		for _, n := range g.Adjacency[node] {
			_, _ = fmt.Fprintln(stdout, "  •", safeNode, "→", sanitize.Terminal(n))
		}
	}

	return nil
}
