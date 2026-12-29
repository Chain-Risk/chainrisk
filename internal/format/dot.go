/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package format

import (
	"fmt"
	"strings"

	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sanitize"
)

func escapeDOT(s string) string {
	clean := sanitize.Terminal(s)
	clean = strings.ReplaceAll(clean, `\`, `\\`)
	clean = strings.ReplaceAll(clean, `"`, `\"`)
	return clean
}

// GraphDOT renders a dependency graph in Graphviz DOT format.
func GraphDOT(g *graph.Graph, maxNodes int) string {
	if maxNodes <= 0 {
		maxNodes = DefaultMaxDiagramNodes
	}
	var b strings.Builder
	b.WriteString("digraph chainrisk {\n  rankdir=LR;\n")
	ids := g.SortedIDs()
	limit := len(ids)
	if limit > maxNodes {
		limit = maxNodes
		_, _ = fmt.Fprintf(&b, "  // Truncated to %d of %d nodes\n", maxNodes, len(ids))
	}
	allowed := make(map[string]struct{}, limit)
	for _, id := range ids[:limit] {
		allowed[id] = struct{}{}
		_, _ = fmt.Fprintf(&b, "  \"%s\" [label=\"%s\"];\n", escapeDOT(id), escapeDOT(g.DisplayLabel(id)))
	}
	for _, id := range ids[:limit] {
		for _, to := range g.Adjacency[id] {
			if _, ok := allowed[to]; ok {
				_, _ = fmt.Fprintf(&b, "  \"%s\" -> \"%s\";\n", escapeDOT(id), escapeDOT(to))
			}
		}
	}
	b.WriteString("}\n")
	return b.String()
}

// BlastDOT renders a blast-radius subgraph in Graphviz DOT format.
func BlastDOT(g *graph.Graph, res *graph.BlastResult, maxNodes int) string {
	if maxNodes <= 0 {
		maxNodes = DefaultMaxDiagramNodes
	}
	var b strings.Builder
	b.WriteString("digraph chainrisk_blast {\n  rankdir=LR;\n")
	_, _ = fmt.Fprintf(&b, "  \"%s\" [label=\"%s\", style=filled, fillcolor=salmon];\n", escapeDOT(res.TargetID), escapeDOT(g.DisplayLabel(res.TargetID)))
	limit := len(res.Impacted)
	if limit > maxNodes-1 && maxNodes > 1 {
		limit = maxNodes - 1
		_, _ = fmt.Fprintf(&b, "  // Truncated to %d of %d impacted nodes\n", limit, len(res.Impacted))
	}
	for _, e := range res.Impacted[:limit] {
		_, _ = fmt.Fprintf(&b, "  \"%s\" [label=\"%s\"];\n", escapeDOT(e.SPDXID), escapeDOT(g.DisplayLabel(e.SPDXID)))
		if len(e.ShortestPath) >= 2 {
			parent := e.ShortestPath[len(e.ShortestPath)-2]
			_, _ = fmt.Fprintf(&b, "  \"%s\" -> \"%s\";\n", escapeDOT(parent), escapeDOT(e.SPDXID))
		}
	}
	b.WriteString("}\n")
	return b.String()
}
