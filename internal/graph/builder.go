/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/
package graph

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

type edgeKey = EdgeKey

// BuildGraph constructs a deterministic dependency graph keyed by package ID
// from the format-agnostic SBOM Document IR.
// Edge direction convention: Adjacency[A] contains B when A depends on B.
func BuildGraph(s *sbom.Document, opts BuildOptions) (*Graph, error) {
	if s == nil {
		return nil, errors.New("cannot build graph from nil SBOM")
	}
	opts = opts.withDefaults()
	if _, err := ParseScope(string(opts.Scope)); err != nil {
		return nil, err
	}

	g := &Graph{
		Packages:  make(map[string]sbom.Package, len(s.Packages)),
		Adjacency: make(map[string][]string, len(s.Packages)),
		Reverse:   make(map[string][]string, len(s.Packages)),
		PURLIndex: make(map[string][]string, len(s.Packages)),
		NameIndex: make(map[string][]string, len(s.Packages)),
		EdgeTypes: make(map[EdgeKey]string, len(s.Relationships)),
		Diagnostics: GraphDiagnostics{
			Format:         s.Format,
			SpecVersion:    s.SpecVersion,
			Scope:          opts.Scope,
			IncludedByType: make(map[string]int),
			SkippedByType:  make(map[string]int),
			Warnings:       append([]string(nil), s.Warnings...),
		},
	}

	for _, pkg := range s.Packages {
		if pkg.SPDXID == "" {
			g.Diagnostics.Warnings = append(g.Diagnostics.Warnings, "skipped package with empty SPDXID")
			continue
		}
		if _, dup := g.Packages[pkg.SPDXID]; dup {
			return nil, fmt.Errorf("duplicate package SPDXID %q", pkg.SPDXID)
		}
		if len(g.Packages) >= opts.MaxNodes {
			return nil, fmt.Errorf("%w: node count exceeds max %d", ErrLimitExceeded, opts.MaxNodes)
		}
		g.Packages[pkg.SPDXID] = pkg
		g.Adjacency[pkg.SPDXID] = nil
		g.Reverse[pkg.SPDXID] = nil
		if pkg.Name != "" {
			g.NameIndex[pkg.Name] = append(g.NameIndex[pkg.Name], pkg.SPDXID)
		}
		purls := pkg.PURLs()
		if len(purls) > 0 {
			g.Diagnostics.WithPURL++
			for _, p := range purls {
				g.PURLIndex[p] = append(g.PURLIndex[p], pkg.SPDXID)
			}
		}
	}

	g.Diagnostics.PackageCount = len(g.Packages)
	if g.Diagnostics.PackageCount > 0 {
		g.Diagnostics.PURLCoveragePct = float64(g.Diagnostics.WithPURL) * 100 / float64(g.Diagnostics.PackageCount)
	}

	seenEdges := make(map[EdgeKey]struct{}, len(s.Relationships))
	edgeCount := 0

	for _, rel := range s.Relationships {
		from, to, included, isLink := mapRelationship(rel, opts.Scope, opts.IncludeContains)
		if !included {
			g.Diagnostics.SkippedByType[rel.RelationshipType]++
			continue
		}

		fromKnown := hasPackage(g.Packages, from)
		toKnown := hasPackage(g.Packages, to)
		if !fromKnown || !toKnown {
			g.Diagnostics.DanglingRefs++
			if !fromKnown {
				g.classifyDangling(from)
			}
			if !toKnown {
				g.classifyDangling(to)
			}
			continue
		}

		if from == to {
			g.Diagnostics.SelfEdges++
			continue
		}

		ek := edgeKey{From: from, To: to}
		if _, dup := seenEdges[ek]; dup {
			g.Diagnostics.DuplicateEdges++
			continue
		}
		if edgeCount >= opts.MaxEdges {
			return nil, fmt.Errorf("%w: edge count exceeds max %d", ErrLimitExceeded, opts.MaxEdges)
		}
		seenEdges[ek] = struct{}{}
		edgeCount++

		g.Adjacency[from] = append(g.Adjacency[from], to)
		g.Reverse[to] = append(g.Reverse[to], from)
		g.EdgeTypes[ek] = rel.RelationshipType
		g.Diagnostics.IncludedByType[rel.RelationshipType]++
		if isLink {
			g.Diagnostics.LinkEdges++
		}
	}

	// Sort all adjacency, reverse, and lookup slices deterministically.
	for id := range g.Packages {
		sort.Strings(g.Adjacency[id])
		sort.Strings(g.Reverse[id])
	}
	for p := range g.PURLIndex {
		sort.Strings(g.PURLIndex[p])
	}
	for n := range g.NameIndex {
		sort.Strings(g.NameIndex[n])
	}

	// Prefer declared roots from the SBOM (e.g. CycloneDX metadata.component or
	// SPDX 3.0 rootElement); fall back to zero-in-degree nodes when none declared.
	seenRoot := make(map[string]struct{}, len(s.RootIDs))
	for _, id := range s.RootIDs {
		if _, ok := g.Packages[id]; !ok {
			continue
		}
		if _, dup := seenRoot[id]; dup {
			continue
		}
		seenRoot[id] = struct{}{}
		g.Diagnostics.DeclaredRootIDs = append(g.Diagnostics.DeclaredRootIDs, id)
	}
	sort.Strings(g.Diagnostics.DeclaredRootIDs)
	if len(g.Diagnostics.DeclaredRootIDs) > 0 {
		g.Diagnostics.RootIDs = append([]string(nil), g.Diagnostics.DeclaredRootIDs...)
	} else {
		for _, id := range g.SortedIDs() {
			if len(g.Reverse[id]) == 0 {
				g.Diagnostics.RootIDs = append(g.Diagnostics.RootIDs, id)
			}
		}
	}

	g.Diagnostics.CycleCount = countCycleSCCs(g)

	if edgeCount == 0 {
		g.Diagnostics.Warnings = append(g.Diagnostics.Warnings, fmt.Sprintf("no dependency edges found for scope %q", opts.Scope))
	}
	if g.Diagnostics.SelfEdges > 0 {
		g.Diagnostics.Warnings = append(g.Diagnostics.Warnings, fmt.Sprintf("skipped %d self-edge(s)", g.Diagnostics.SelfEdges))
	}
	if g.Diagnostics.DanglingRefs > 0 {
		g.Diagnostics.Warnings = append(g.Diagnostics.Warnings, fmt.Sprintf("skipped %d dangling relationship(s)", g.Diagnostics.DanglingRefs))
	}
	if g.Diagnostics.DuplicateEdges > 0 {
		g.Diagnostics.Warnings = append(g.Diagnostics.Warnings, fmt.Sprintf("deduplicated %d duplicate edge(s)", g.Diagnostics.DuplicateEdges))
	}
	if edgeCount > 0 {
		orphans := 0
		for _, id := range g.SortedIDs() {
			if len(g.Adjacency[id]) == 0 && len(g.Reverse[id]) == 0 {
				orphans++
			}
		}
		if orphans > 0 {
			g.Diagnostics.Warnings = append(g.Diagnostics.Warnings, fmt.Sprintf("%d orphan package(s) have no dependency edges", orphans))
		}
	}
	if g.Diagnostics.PackageCount > 0 && g.Diagnostics.WithPURL == 0 {
		g.Diagnostics.Warnings = append(g.Diagnostics.Warnings, "no PURL external references found in packages")
	}

	return g, nil
}

// mapRelationship converts an SPDX relationship into (dependent -> dependency)
// direction according to scope and includeContains.
func mapRelationship(rel sbom.Relationship, scope Scope, includeContains bool) (from, to string, included, isLink bool) {
	a, b := rel.SpdxElementID, rel.RelatedSpdxElement
	switch rel.RelationshipType {
	case "DEPENDS_ON":
		return a, b, true, false
	case "DEPENDENCY_OF", "RUNTIME_DEPENDENCY_OF":
		// B <type> A => A depends on B.
		return b, a, true, false
	case "STATIC_LINK", "DYNAMIC_LINK":
		return a, b, true, true
	case "CONTAINS":
		if includeContains {
			return a, b, true, false
		}
		return "", "", false, false
	case "DEV_DEPENDENCY_OF", "DEV_TOOL_OF":
		if scope == ScopeDev || scope == ScopeAll {
			return a, b, true, false
		}
		return "", "", false, false
	case "OPTIONAL_DEPENDENCY_OF":
		if scope == ScopeAll {
			return a, b, true, false
		}
		return "", "", false, false
	case "BUILD_DEPENDENCY_OF", "BUILD_TOOL_OF":
		if scope == ScopeBuild || scope == ScopeAll {
			return a, b, true, false
		}
		return "", "", false, false
	default:
		return "", "", false, false
	}
}

func hasPackage(pkgs map[string]sbom.Package, id string) bool {
	if id == "" {
		return false
	}
	_, ok := pkgs[id]
	return ok
}

func (g *Graph) classifyDangling(id string) {
	switch {
	case id == "NOASSERTION":
		g.Diagnostics.DanglingNoAssertion++
	case id == "NONE":
		g.Diagnostics.DanglingNone++
	case strings.Contains(id, "DocumentRef-"):
		g.Diagnostics.DanglingExternal++
	default:
		g.Diagnostics.DanglingUnknown++
	}
}

// countCycleSCCs uses iterative Tarjan's algorithm to count strongly connected
// components of size > 1 without risking stack overflow on deep graphs.
func countCycleSCCs(g *Graph) int {
	ids := g.SortedIDs()
	index := 0
	indices := make(map[string]int, len(ids))
	lowlink := make(map[string]int, len(ids))
	onStack := make(map[string]bool, len(ids))
	var tarjanStack []string
	cycles := 0

	type frame struct {
		node string
		next int
	}

	for _, start := range ids {
		if _, visited := indices[start]; visited {
			continue
		}
		callStack := []frame{{node: start, next: 0}}
		indices[start] = index
		lowlink[start] = index
		index++
		tarjanStack = append(tarjanStack, start)
		onStack[start] = true

		for len(callStack) > 0 {
			top := &callStack[len(callStack)-1]
			neighbors := g.Adjacency[top.node]
			if top.next < len(neighbors) {
				w := neighbors[top.next]
				top.next++
				if _, visited := indices[w]; !visited {
					indices[w] = index
					lowlink[w] = index
					index++
					tarjanStack = append(tarjanStack, w)
					onStack[w] = true
					callStack = append(callStack, frame{node: w, next: 0})
				} else if onStack[w] && indices[w] < lowlink[top.node] {
					lowlink[top.node] = indices[w]
				}
				continue
			}

			node := top.node
			callStack = callStack[:len(callStack)-1]
			if len(callStack) > 0 {
				parent := callStack[len(callStack)-1].node
				if lowlink[node] < lowlink[parent] {
					lowlink[parent] = lowlink[node]
				}
			}
			if lowlink[node] == indices[node] {
				size := 0
				for {
					w := tarjanStack[len(tarjanStack)-1]
					tarjanStack = tarjanStack[:len(tarjanStack)-1]
					onStack[w] = false
					size++
					if w == node {
						break
					}
				}
				if size > 1 {
					cycles++
				}
			}
		}
	}

	return cycles
}
