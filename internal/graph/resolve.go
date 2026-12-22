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
)

// AmbiguousTargetError is returned when a target matches multiple packages.
type AmbiguousTargetError struct {
	Target     string
	Candidates []string
}

func (e *AmbiguousTargetError) Error() string {
	return fmt.Sprintf("ambiguous target %q matches %d packages: %s",
		e.Target, len(e.Candidates), strings.Join(e.Candidates, ", "))
}

// TargetNotFoundError is returned when a target does not match any package.
type TargetNotFoundError struct {
	Target      string
	Suggestions []string
}

func (e *TargetNotFoundError) Error() string {
	if len(e.Suggestions) == 0 {
		return fmt.Sprintf("target %q not found in graph", e.Target)
	}
	return fmt.Sprintf("target %q not found in graph; did you mean: %s",
		e.Target, strings.Join(e.Suggestions, ", "))
}

// ResolveTarget resolves a user-supplied target string to a unique package
// SPDXID using priority: SPDXID -> PURL -> name@version -> unique name.
func (g *Graph) ResolveTarget(target string) (string, error) {
	if g == nil {
		return "", errors.New("cannot resolve target in nil graph")
	}
	if target == "" {
		return "", errors.New("target must not be empty")
	}

	// 1. Exact SPDXID
	if _, ok := g.Packages[target]; ok {
		return target, nil
	}

	// 2. Exact PURL
	if matches := g.PURLIndex[target]; len(matches) == 1 {
		return matches[0], nil
	} else if len(matches) > 1 {
		return "", &AmbiguousTargetError{
			Target:     target,
			Candidates: g.formatCandidates(matches),
		}
	}

	// 3. Exact name@version
	var nvMatches []string
	for _, id := range g.SortedIDs() {
		pkg := g.Packages[id]
		if pkg.Name != "" && pkg.VersionInfo != "" && pkg.Name+"@"+pkg.VersionInfo == target {
			nvMatches = append(nvMatches, id)
		}
	}
	if len(nvMatches) == 1 {
		return nvMatches[0], nil
	} else if len(nvMatches) > 1 {
		return "", &AmbiguousTargetError{
			Target:     target,
			Candidates: g.formatCandidates(nvMatches),
		}
	}

	// 4. Unique name
	if matches := g.NameIndex[target]; len(matches) == 1 {
		return matches[0], nil
	} else if len(matches) > 1 {
		return "", &AmbiguousTargetError{
			Target:     target,
			Candidates: g.formatCandidates(matches),
		}
	}

	return "", &TargetNotFoundError{
		Target:      target,
		Suggestions: g.suggestTargets(target, 3),
	}
}

func (g *Graph) formatCandidates(ids []string) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		pkg := g.Packages[id]
		label := id
		if pkg.VersionInfo != "" {
			label += " (version=" + pkg.VersionInfo + ")"
		}
		if purls := pkg.PURLs(); len(purls) > 0 {
			label += " [" + purls[0] + "]"
		}
		out = append(out, label)
	}
	return out
}

func (g *Graph) suggestTargets(target string, max int) []string {
	lowerTarget := strings.ToLower(target)
	type scored struct {
		label string
		dist  int
		sub   bool
	}
	seen := make(map[string]struct{})
	var candidates []scored

	for _, id := range g.SortedIDs() {
		pkg := g.Packages[id]
		keys := []string{pkg.Name, id}
		if pkg.Name != "" && pkg.VersionInfo != "" {
			keys = append(keys, pkg.Name+"@"+pkg.VersionInfo)
		}
		bestDist := -1
		bestKey := ""
		bestSub := false
		for _, k := range keys {
			if k == "" {
				continue
			}
			lk := strings.ToLower(k)
			sub := strings.Contains(lk, lowerTarget) || strings.Contains(lowerTarget, lk)
			d := editDistance(lowerTarget, lk)
			if bestDist == -1 || (sub && !bestSub) || (sub == bestSub && d < bestDist) {
				bestDist = d
				bestKey = k
				bestSub = sub
			}
		}
		if bestKey == "" {
			continue
		}
		if _, ok := seen[bestKey]; ok {
			continue
		}
		// Only suggest reasonably close matches.
		threshold := len(lowerTarget)/2 + 2
		if threshold < 3 {
			threshold = 3
		}
		if bestSub || bestDist <= threshold {
			seen[bestKey] = struct{}{}
			candidates = append(candidates, scored{label: bestKey, dist: bestDist, sub: bestSub})
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].sub != candidates[j].sub {
			return candidates[i].sub
		}
		if candidates[i].dist != candidates[j].dist {
			return candidates[i].dist < candidates[j].dist
		}
		return candidates[i].label < candidates[j].label
	})

	if len(candidates) > max {
		candidates = candidates[:max]
	}
	out := make([]string, len(candidates))
	for i, c := range candidates {
		out[i] = c.label
	}
	return out
}

func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		curr[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 0
			if ra[i-1] != rb[j-1] {
				cost = 1
			}
			del := prev[j] + 1
			ins := curr[j-1] + 1
			sub := prev[j-1] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			curr[j] = m
		}
		prev, curr = curr, prev
	}
	return prev[len(rb)]
}
