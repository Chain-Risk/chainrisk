/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/
package cli

import (
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sanitize"
	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

/*TO DO SPDX incorporation along with jsongold*/

// RunSBOMInfo parses an SBOM file and prints package count and dependency edges
// to stdout. Stdin ("-") is reserved for Phase 2.
func RunSBOMInfo(file string, stdin io.Reader, stdout, stderr io.Writer, opts Options) error {
	_ = stdin
	_ = stderr
	if file == "-" {
		return errors.New("reading SBOM from stdin ('-') is not supported yet")
	}

	result, err := sbom.ParseSBOM(file)
	if err != nil {
		return fmt.Errorf("failed to parse SBOM %s: %s", sanitize.Terminal(file), sanitize.Terminal(err.Error()))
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
