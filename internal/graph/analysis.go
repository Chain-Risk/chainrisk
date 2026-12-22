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
	for _, id := range ids {
		res, err := g.BlastRadius(ctx, id, opts)
		if err != nil {
			return nil, err
		}
		var purl string
		if purls := res.Target.PURLs(); len(purls) > 0 {
			purl = purls[0]
		}
		out = append(out, Chokepoint{
			SPDXID:          id,
			Name:            res.Target.Name,
			Version:         res.Target.VersionInfo,
			PURL:            purl,
			DirectCount:     res.DirectCount,
			TransitiveCount: res.TransitiveCount,
			TotalDownstream: res.TotalDownstream,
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
	Key         string `json:"key"`
	SPDXID      string `json:"spdxId"`
	Name        string `json:"name"`
	Version     string `json:"version,omitempty"`
	PURL        string `json:"purl,omitempty"`
	OldImpact   int    `json:"oldImpact"`
	NewImpact   int    `json:"newImpact"`
	DeltaImpact int    `json:"deltaImpact"`
	Change      string `json:"change"` // "added", "removed", "changed"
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

// DiffGraphs compares downstream impact between base and head graphs.
// Packages are matched by first PURL, then name@version, then SPDXID.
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
				Version:     b.Version,
				PURL:        b.PURL,
				OldImpact:   b.TotalDownstream,
				NewImpact:   0,
				DeltaImpact: -b.TotalDownstream,
				Change:      "removed",
			})
		case b.TotalDownstream != h.TotalDownstream:
			entry := DiffEntry{
				Key:         k,
				SPDXID:      h.SPDXID,
				Name:        h.Name,
				Version:     h.Version,
				PURL:        h.PURL,
				OldImpact:   b.TotalDownstream,
				NewImpact:   h.TotalDownstream,
				DeltaImpact: h.TotalDownstream - b.TotalDownstream,
				Change:      "changed",
			}
			res.Changed = append(res.Changed, entry)
			if highImpactThreshold > 0 && entry.NewImpact > entry.OldImpact && entry.NewImpact >= highImpactThreshold {
				res.NewHighImpact = append(res.NewHighImpact, entry)
			}
		}
	}

	return res, nil
}

func computeImpactMap(ctx context.Context, g *Graph, opts BlastOptions) (map[string]Chokepoint, error) {
	cps, err := g.Chokepoints(ctx, 0, opts)
	if err != nil {
		return nil, err
	}
	m := make(map[string]Chokepoint, len(cps))
	for _, cp := range cps {
		pkg := g.Packages[cp.SPDXID]
		key := stablePackageKey(pkg)
		// If key collides inside one graph, fall back to SPDXID to avoid overwriting.
		if _, exists := m[key]; exists {
			key = cp.SPDXID
		}
		m[key] = cp
	}
	return m, nil
}

func stablePackageKey(pkg sbom.Package) string {
	if purls := pkg.PURLs(); len(purls) > 0 {
		return purls[0]
	}
	if pkg.Name != "" && pkg.VersionInfo != "" {
		return pkg.Name + "@" + pkg.VersionInfo
	}
	return pkg.SPDXID
}
