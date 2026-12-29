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
	"io"
	"os"
	"sort"

	"github.com/Chain-Risk/chainrisk/internal/sanitize"
	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

// Default graph limits.
const (
	DefaultMaxNodes = 250_000
	DefaultMaxEdges = 1_000_000
)

// ErrLimitExceeded is returned (wrapped) when a graph or traversal limit/timeout is hit.
var ErrLimitExceeded = errors.New("graph limit exceeded")

// Scope controls which dependency relationship types are included in the graph.
type Scope string

const (
	ScopeRuntime Scope = "runtime"
	ScopeDev     Scope = "dev"
	ScopeBuild   Scope = "build"
	ScopeAll     Scope = "all"
)

// ParseScope validates and parses a scope string.
func ParseScope(s string) (Scope, error) {
	switch Scope(s) {
	case "", ScopeRuntime:
		return ScopeRuntime, nil
	case ScopeDev:
		return ScopeDev, nil
	case ScopeBuild:
		return ScopeBuild, nil
	case ScopeAll:
		return ScopeAll, nil
	default:
		return "", fmt.Errorf("invalid scope %q (allowed: runtime, dev, build, all)", s)
	}
}

// BuildOptions configures graph construction bounds and relationship scoping.
type BuildOptions struct {
	Scope           Scope
	MaxNodes        int
	MaxEdges        int
	IncludeContains bool
}

// DefaultBuildOptions returns default runtime-scoped graph build options.
func DefaultBuildOptions() BuildOptions {
	return BuildOptions{
		Scope:    ScopeRuntime,
		MaxNodes: DefaultMaxNodes,
		MaxEdges: DefaultMaxEdges,
	}
}

func (o BuildOptions) withDefaults() BuildOptions {
	if o.Scope == "" {
		o.Scope = ScopeRuntime
	}
	if o.MaxNodes <= 0 {
		o.MaxNodes = DefaultMaxNodes
	}
	if o.MaxEdges <= 0 {
		o.MaxEdges = DefaultMaxEdges
	}
	return o
}

// GraphDiagnostics captures completeness metrics and warnings from graph construction.
type GraphDiagnostics struct {
	Format              sbom.InputFormat `json:"format,omitempty"`
	SpecVersion         string           `json:"specVersion,omitempty"`
	Scope               Scope            `json:"scope"`
	PackageCount        int              `json:"packageCount"`
	WithPURL            int              `json:"withPurl"`
	PURLCoveragePct     float64          `json:"purlCoveragePct"`
	IncludedByType      map[string]int   `json:"includedByType"`
	LinkEdges           int              `json:"linkEdges"`
	SkippedByType       map[string]int   `json:"skippedByType"`
	DuplicateEdges      int              `json:"duplicateEdges"`
	SelfEdges           int              `json:"selfEdges"`
	DanglingRefs        int              `json:"danglingRefs"`
	DanglingNoAssertion int              `json:"danglingNoAssertion"`
	DanglingNone        int              `json:"danglingNone"`
	DanglingExternal    int              `json:"danglingExternal"`
	DanglingUnknown     int              `json:"danglingUnknown"`
	DeclaredRootIDs     []string         `json:"declaredRootIds,omitempty"`
	RootIDs             []string         `json:"rootIds"`
	CycleCount          int              `json:"cycleCount"`
	Warnings            []string         `json:"warnings,omitempty"`
}

// Graph represents a deterministic dependency graph keyed by package SPDXID.
// Adjacency[A] contains B when A depends on B.
// Reverse[B] contains A when A depends on B (downstream impact direction).
// EdgeKey uniquely identifies a directed edge (From -> To) without string concatenation.
type EdgeKey struct {
	From string
	To   string
}

type Graph struct {
	Packages    map[string]sbom.Package
	Adjacency   map[string][]string
	Reverse     map[string][]string
	PURLIndex   map[string][]string
	NameIndex   map[string][]string
	EdgeTypes   map[EdgeKey]string
	Diagnostics GraphDiagnostics
}

// EdgeType returns the recorded relationship type for edge (from -> to), if known.
func (g *Graph) EdgeType(from, to string) string {
	if g == nil || g.EdgeTypes == nil {
		return ""
	}
	return g.EdgeTypes[EdgeKey{From: from, To: to}]
}

// SortedIDs returns all package IDs in deterministic ascending order.
func (g *Graph) SortedIDs() []string {
	if g == nil || len(g.Packages) == 0 {
		return nil
	}
	ids := make([]string, 0, len(g.Packages))
	for id := range g.Packages {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// DisplayLabel formats a package as a human-readable label including group and ID.
func (g *Graph) DisplayLabel(id string) string {
	if g == nil {
		return id
	}
	pkg, ok := g.Packages[id]
	if !ok {
		return id
	}
	name := pkg.Name
	if name == "" {
		return id
	}
	if pkg.Group != "" {
		name = pkg.Group + "/" + name
	}
	if pkg.VersionInfo != "" {
		return fmt.Sprintf("%s@%s (%s)", name, pkg.VersionInfo, id)
	}
	return fmt.Sprintf("%s (%s)", name, id)
}

// WriteTo writes the graph edges to w in deterministic sorted order, sanitized
// for terminal output.
func (g *Graph) WriteTo(w io.Writer) (int64, error) {
	if g == nil {
		return 0, nil
	}
	var total int64
	for _, node := range g.SortedIDs() {
		safeNode := sanitize.Terminal(g.DisplayLabel(node))
		for _, n := range g.Adjacency[node] {
			written, err := fmt.Fprintf(w, "%s → %s\n", safeNode, sanitize.Terminal(g.DisplayLabel(n)))
			total += int64(written)
			if err != nil {
				return total, err
			}
		}
	}
	return total, nil
}

// Print writes the graph edges to stdout in deterministic order.
func (g *Graph) Print() {
	_, _ = g.WriteTo(os.Stdout)
}
