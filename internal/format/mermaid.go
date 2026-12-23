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

// DefaultMaxDiagramNodes caps Mermaid output size to keep diagrams readable and bounded.
const DefaultMaxDiagramNodes = 50

// EscapeMermaid sanitizes control/ANSI/bidi chars and escapes Mermaid syntax
// delimiters, HTML tags, and %%{init:...}%% directives inside quoted labels.
func EscapeMermaid(s string) string {
	s = sanitize.Terminal(s)
	// Neutralize Mermaid comment/directive introducers first.
	s = strings.ReplaceAll(s, "%%", "% %")

	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&quot;")
		case '\'':
			b.WriteString("&#39;")
		case '`':
			b.WriteString("&#96;")
		case '[':
			b.WriteString("&#91;")
		case ']':
			b.WriteString("&#93;")
		case '(':
			b.WriteString("&#40;")
		case ')':
			b.WriteString("&#41;")
		case '{':
			b.WriteString("&#123;")
		case '}':
			b.WriteString("&#125;")
		case ';':
			b.WriteString("&#59;")
		case '|':
			b.WriteString("&#124;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// GraphMermaid renders a Mermaid flowchart for g capped at maxNodes.
func GraphMermaid(g *graph.Graph, maxNodes int) string {
	if maxNodes <= 0 {
		maxNodes = DefaultMaxDiagramNodes
	}
	var b strings.Builder
	b.WriteString("flowchart TD\n")
	if g == nil {
		return b.String()
	}

	ids := g.SortedIDs()
	total := len(ids)
	truncated := false
	if len(ids) > maxNodes {
		ids = ids[:maxNodes]
		truncated = true
	}

	nodeMap := make(map[string]string, len(ids))
	for i, id := range ids {
		alias := fmt.Sprintf("n%d", i)
		nodeMap[id] = alias
		fmt.Fprintf(&b, "  %s[\"%s\"]\n", alias, EscapeMermaid(g.DisplayLabel(id)))
	}
	for _, from := range ids {
		fromAlias := nodeMap[from]
		for _, to := range g.Adjacency[from] {
			if toAlias, ok := nodeMap[to]; ok {
				fmt.Fprintf(&b, "  %s --> %s\n", fromAlias, toAlias)
			}
		}
	}
	if truncated {
		fmt.Fprintf(&b, "  %%%% Truncated: showing %d of %d nodes\n", maxNodes, total)
	}
	return b.String()
}

// BlastMermaid renders downstream blast-radius impact as a Mermaid flowchart.
func BlastMermaid(g *graph.Graph, res *graph.BlastResult, maxNodes int) string {
	if maxNodes <= 0 {
		maxNodes = DefaultMaxDiagramNodes
	}
	var b strings.Builder
	b.WriteString("flowchart BT\n")
	if g == nil || res == nil {
		return b.String()
	}

	// Order: target first, then impacted (already sorted by Depth ASC, SPDXID ASC).
	ordered := make([]string, 0, 1+len(res.Impacted))
	ordered = append(ordered, res.TargetID)
	for _, e := range res.Impacted {
		ordered = append(ordered, e.SPDXID)
	}

	total := len(ordered)
	truncated := false
	if len(ordered) > maxNodes {
		ordered = ordered[:maxNodes]
		truncated = true
	}

	nodeMap := make(map[string]string, len(ordered))
	for i, id := range ordered {
		alias := fmt.Sprintf("n%d", i)
		nodeMap[id] = alias
		fmt.Fprintf(&b, "  %s[\"%s\"]\n", alias, EscapeMermaid(g.DisplayLabel(id)))
	}
	for _, id := range ordered {
		fromAlias := nodeMap[id]
		for _, next := range g.Reverse[id] {
			if toAlias, ok := nodeMap[next]; ok {
				fmt.Fprintf(&b, "  %s --> %s\n", fromAlias, toAlias)
			}
		}
	}
	if truncated {
		fmt.Fprintf(&b, "  %%%% Truncated: showing %d of %d nodes\n", maxNodes, total)
	}
	return b.String()
}

// ChokepointsMermaid renders top chokepoints as a Mermaid flowchart.
func ChokepointsMermaid(g *graph.Graph, cps []graph.Chokepoint, maxNodes int) string {
	if maxNodes <= 0 {
		maxNodes = DefaultMaxDiagramNodes
	}
	var b strings.Builder
	b.WriteString("flowchart LR\n")
	total := len(cps)
	truncated := false
	if len(cps) > maxNodes {
		cps = cps[:maxNodes]
		truncated = true
	}
	for i, cp := range cps {
		label := fmt.Sprintf("%s (impact: %d)", g.DisplayLabel(cp.SPDXID), cp.TotalDownstream)
		fmt.Fprintf(&b, "  n%d[\"%s\"]\n", i, EscapeMermaid(label))
	}
	if truncated {
		fmt.Fprintf(&b, "  %%%% Truncated: showing %d of %d nodes\n", maxNodes, total)
	}
	return b.String()
}

// DiffMermaid renders added/removed/changed packages as a Mermaid flowchart.
func DiffMermaid(res *graph.DiffResult, maxNodes int) string {
	if maxNodes <= 0 {
		maxNodes = DefaultMaxDiagramNodes
	}
	var b strings.Builder
	b.WriteString("flowchart LR\n")
	if res == nil {
		return b.String()
	}
	all := make([]graph.DiffEntry, 0, len(res.Added)+len(res.Changed)+len(res.Removed))
	all = append(all, res.Added...)
	all = append(all, res.Changed...)
	all = append(all, res.Removed...)
	total := len(all)
	truncated := false
	if len(all) > maxNodes {
		all = all[:maxNodes]
		truncated = true
	}
	for i, e := range all {
		label := fmt.Sprintf("[%s] %s (%d -> %d)", e.Change, e.Key, e.OldImpact, e.NewImpact)
		fmt.Fprintf(&b, "  n%d[\"%s\"]\n", i, EscapeMermaid(label))
	}
	if truncated {
		fmt.Fprintf(&b, "  %%%% Truncated: showing %d of %d nodes\n", maxNodes, total)
	}
	return b.String()
}
