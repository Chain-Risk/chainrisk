/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package graph

import (
	"context"
	"errors"
	"sort"
	"strings"

	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

// Chokepoint summarizes the downstream blast radius of a single package.
type Chokepoint struct {
	SPDXID          string `json:"spdxId"`
	Name            string `json:"name"`
	Version         string `json:"version,omitempty"`
	PURL            string `json:"purl,omitempty"`
	DirectCount     int    `json:"directCount"`
	TransitiveCount int    `json:"transitiveCount"`
	TotalDownstream int    `json:"totalDownstream"`
}

// Chokepoints ranks packages by total downstream impact descending (ties broken
// by direct impact descending, then SPDXID ascending). top <= 0 returns all.
func (g *Graph) Chokepoints(ctx context.Context, top int, opts BlastOptions) ([]Chokepoint, error) {
	if g == nil {
		return nil, errors.New("cannot compute chokepoints on nil graph")
	}
	ids := g.SortedIDs()
	out := make([]Chokepoint, 0, len(ids))
	useFastPath := opts.MaxDepth == 0 && (opts.MaxNodes <= 0 || len(ids) <= opts.MaxNodes)
	var fastCounts map[string]reachCounts
	if useFastPath {
		var err error
		fastCounts, err = g.allDownstreamCounts(ctx, opts)
		if err != nil {
			return nil, err
		}
	}
	for _, id := range ids {
		var direct, transitive, total int
		if useFastPath {
			rc := fastCounts[id]
			direct, transitive, total = rc.direct, rc.transitive, rc.total
		} else {
			var err error
			direct, transitive, total, err = g.DownstreamCounts(ctx, id, opts)
			if err != nil {
				return nil, err
			}
		}
		pkg := g.Packages[id]
		var purl string
		if purls := pkg.PURLs(); len(purls) > 0 {
			purl = purls[0]
		}
		name := pkg.Name
		if pkg.Group != "" {
			name = pkg.Group + "/" + name
		}
		out = append(out, Chokepoint{
			SPDXID:          id,
			Name:            name,
			Version:         pkg.VersionInfo,
			PURL:            purl,
			DirectCount:     direct,
			TransitiveCount: transitive,
			TotalDownstream: total,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TotalDownstream != out[j].TotalDownstream {
			return out[i].TotalDownstream > out[j].TotalDownstream
		}
		if out[i].DirectCount != out[j].DirectCount {
			return out[i].DirectCount > out[j].DirectCount
		}
		return out[i].SPDXID < out[j].SPDXID
	})
	if top > 0 && len(out) > top {
		out = out[:top]
	}
	return out, nil
}

// DiffEntry describes one package difference between base and head graphs.
type DiffEntry struct {
	Key              string   `json:"key"`
	SPDXID           string   `json:"spdxId"`
	Name             string   `json:"name"`
	OldVersion       string   `json:"oldVersion,omitempty"`
	NewVersion       string   `json:"newVersion,omitempty"`
	Version          string   `json:"version,omitempty"`
	PURL             string   `json:"purl,omitempty"`
	OldImpact        int      `json:"oldImpact"`
	NewImpact        int      `json:"newImpact"`
	DeltaImpact      int      `json:"deltaImpact"`
	NewlyImpacted    []string `json:"newlyImpacted,omitempty"`
	NoLongerImpacted []string `json:"noLongerImpacted,omitempty"`
	Change           string   `json:"change"` // "added", "removed", "changed"
}

// DiffResult summarizes package and downstream-impact differences between two graphs.
type DiffResult struct {
	BaseFormat    sbom.InputFormat `json:"baseFormat,omitempty"`
	HeadFormat    sbom.InputFormat `json:"headFormat,omitempty"`
	BaseSpec      string           `json:"baseSpec,omitempty"`
	HeadSpec      string           `json:"headSpec,omitempty"`
	Scope         Scope            `json:"scope"`
	Added         []DiffEntry      `json:"added"`
	Removed       []DiffEntry      `json:"removed"`
	Changed       []DiffEntry      `json:"changed"`
	NewHighImpact []DiffEntry      `json:"newHighImpact"`
	Warnings      []string         `json:"warnings,omitempty"`
}

const maxSetDiffNodes = 50_000

// DiffGraphs compares downstream impact between base and head graphs.
// Packages are matched by versionless PURL, then group/name (or name), then SPDXID,
// so routine version bumps are reported as "changed" rather than removed+added.
// When highImpactThreshold > 0, newly added or increased-impact packages with
// NewImpact >= highImpactThreshold are listed in NewHighImpact.
func DiffGraphs(ctx context.Context, base, head *Graph, opts BlastOptions, highImpactThreshold int) (*DiffResult, error) {
	if base == nil || head == nil {
		return nil, errors.New("cannot diff nil graph")
	}

	baseStats, err := computeImpactMap(ctx, base, opts)
	if err != nil {
		return nil, err
	}
	headStats, err := computeImpactMap(ctx, head, opts)
	if err != nil {
		return nil, err
	}

	res := &DiffResult{
		BaseFormat:    base.Diagnostics.Format,
		HeadFormat:    head.Diagnostics.Format,
		BaseSpec:      base.Diagnostics.SpecVersion,
		HeadSpec:      head.Diagnostics.SpecVersion,
		Scope:         head.Diagnostics.Scope,
		Added:         make([]DiffEntry, 0),
		Removed:       make([]DiffEntry, 0),
		Changed:       make([]DiffEntry, 0),
		NewHighImpact: make([]DiffEntry, 0),
	}
	if base.Diagnostics.Format != "" && head.Diagnostics.Format != "" && base.Diagnostics.Format != head.Diagnostics.Format {
		res.Warnings = append(res.Warnings, "cross-format diff: comparing "+string(base.Diagnostics.Format)+" against "+string(head.Diagnostics.Format))
	}

	computeSetDelta := len(base.Packages) <= maxSetDiffNodes && len(head.Packages) <= maxSetDiffNodes

	seenKeys := make(map[string]struct{}, len(baseStats)+len(headStats))
	for k := range baseStats {
		seenKeys[k] = struct{}{}
	}
	for k := range headStats {
		seenKeys[k] = struct{}{}
	}

	keys := make([]string, 0, len(seenKeys))
	for k := range seenKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		b, inBase := baseStats[k]
		h, inHead := headStats[k]
		switch {
		case !inBase && inHead:
			entry := DiffEntry{
				Key:         k,
				SPDXID:      h.SPDXID,
				Name:        h.Name,
				NewVersion:  h.Version,
				Version:     h.Version,
				PURL:        h.PURL,
				OldImpact:   0,
				NewImpact:   h.TotalDownstream,
				DeltaImpact: h.TotalDownstream,
				Change:      "added",
			}
			res.Added = append(res.Added, entry)
			if highImpactThreshold > 0 && entry.NewImpact >= highImpactThreshold {
				res.NewHighImpact = append(res.NewHighImpact, entry)
			}
		case inBase && !inHead:
			res.Removed = append(res.Removed, DiffEntry{
				Key:         k,
				SPDXID:      b.SPDXID,
				Name:        b.Name,
				OldVersion:  b.Version,
				Version:     b.Version,
				PURL:        b.PURL,
				OldImpact:   b.TotalDownstream,
				NewImpact:   0,
				DeltaImpact: -b.TotalDownstream,
				Change:      "removed",
			})
		default:
			var newly, removed []string
			if computeSetDelta {
				newly, removed = diffDownstreamSets(base, b.SPDXID, head, h.SPDXID, opts.MaxDepth)
			}
			if b.TotalDownstream != h.TotalDownstream || b.Version != h.Version || len(newly) > 0 || len(removed) > 0 {
				entry := DiffEntry{
					Key:              k,
					SPDXID:           h.SPDXID,
					Name:             h.Name,
					OldVersion:       b.Version,
					NewVersion:       h.Version,
					Version:          h.Version,
					PURL:             h.PURL,
					OldImpact:        b.TotalDownstream,
					NewImpact:        h.TotalDownstream,
					DeltaImpact:      h.TotalDownstream - b.TotalDownstream,
					NewlyImpacted:    newly,
					NoLongerImpacted: removed,
					Change:           "changed",
				}
				res.Changed = append(res.Changed, entry)
				if highImpactThreshold > 0 && entry.NewImpact > entry.OldImpact && entry.NewImpact >= highImpactThreshold {
					res.NewHighImpact = append(res.NewHighImpact, entry)
				}
			}
		}
	}

	return res, nil
}

func diffDownstreamSets(base *Graph, baseID string, head *Graph, headID string, maxDepth int) (newly, noLonger []string) {
	bSet := downstreamCanonicalSet(base, baseID, maxDepth)
	hSet := downstreamCanonicalSet(head, headID, maxDepth)
	for k := range hSet {
		if _, ok := bSet[k]; !ok {
			newly = append(newly, k)
		}
	}
	for k := range bSet {
		if _, ok := hSet[k]; !ok {
			noLonger = append(noLonger, k)
		}
	}
	sort.Strings(newly)
	sort.Strings(noLonger)
	return newly, noLonger
}

func downstreamCanonicalSet(g *Graph, targetID string, maxDepth int) map[string]struct{} {
	type qItem struct {
		id    string
		depth int
	}
	visited := map[string]struct{}{targetID: {}}
	out := make(map[string]struct{})
	queue := []qItem{{id: targetID, depth: 0}}
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		if maxDepth > 0 && cur.depth >= maxDepth {
			continue
		}
		for _, next := range g.Reverse[cur.id] {
			if _, seen := visited[next]; seen {
				continue
			}
			visited[next] = struct{}{}
			out[CanonicalPackageKey(g.Packages[next])] = struct{}{}
			queue = append(queue, qItem{id: next, depth: cur.depth + 1})
		}
	}
	return out
}

func computeImpactMap(ctx context.Context, g *Graph, opts BlastOptions) (map[string]Chokepoint, error) {
	cps, err := g.Chokepoints(ctx, 0, opts)
	if err != nil {
		return nil, err
	}
	m := make(map[string]Chokepoint, len(cps))
	for _, cp := range cps {
		pkg := g.Packages[cp.SPDXID]
		key := CanonicalPackageKey(pkg)
		// If key collides inside one graph (e.g. two versions installed side by side),
		// fall back to PURL/name@version then SPDXID to avoid overwriting.
		if _, exists := m[key]; exists {
			key = versionedPackageKey(pkg)
		}
		if _, exists := m[key]; exists {
			key = cp.SPDXID
		}
		m[key] = cp
	}
	return m, nil
}

// CanonicalPackageKey returns a versionless stable identity for matching a
// package across SBOM revisions (e.g., policy waivers and diff correlation).
func CanonicalPackageKey(pkg sbom.Package) string {
	if purls := pkg.PURLs(); len(purls) > 0 {
		return StripPURLVersion(purls[0])
	}
	if pkg.Group != "" && pkg.Name != "" {
		return pkg.Group + "/" + pkg.Name
	}
	if pkg.Name != "" {
		return pkg.Name
	}
	return pkg.SPDXID
}

func versionedPackageKey(pkg sbom.Package) string {
	if purls := pkg.PURLs(); len(purls) > 0 {
		return purls[0]
	}
	if pkg.Name != "" && pkg.VersionInfo != "" {
		return pkg.Name + "@" + pkg.VersionInfo
	}
	return pkg.SPDXID
}

// StripPURLVersion removes @version, ?qualifiers, and #subpath from a PURL so
// patch/minor bumps keep the same canonical package key.
func StripPURLVersion(purl string) string {
	s := purl
	if i := strings.IndexByte(s, '#'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '?'); i >= 0 {
		s = s[:i]
	}
	if at := strings.LastIndexByte(s, '@'); at > 0 {
		// Ensure '@' is not part of the npm scope after the first slash (e.g. pkg:npm/@babel/core).
		if slash := strings.LastIndexByte(s, '/'); at > slash {
			s = s[:at]
		}
	}
	return s
}
