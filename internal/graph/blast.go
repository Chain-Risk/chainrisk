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
	"fmt"
	"sort"
	"time"

	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

// BlastOptions configures blast-radius traversal bounds.
type BlastOptions struct {
	MaxDepth int           // 0 means unlimited
	MaxNodes int           // 0 uses DefaultMaxNodes
	Timeout  time.Duration // 0 means no extra timeout beyond ctx
}

// ImpactEntry describes one downstream package impacted by the target.
type ImpactEntry struct {
	SPDXID       string   `json:"spdxId"`
	Name         string   `json:"name"`
	Version      string   `json:"version,omitempty"`
	PURL         string   `json:"purl,omitempty"`
	Depth        int      `json:"depth"`
	Direct       bool     `json:"direct"`
	ShortestPath []string `json:"shortestPath,omitempty"`
}

// BlastResult contains the target metadata, counts, and deterministically sorted impact list.
type BlastResult struct {
	TargetID        string        `json:"targetId"`
	Target          sbom.Package  `json:"target"`
	DirectCount     int           `json:"directCount"`
	TransitiveCount int           `json:"transitiveCount"`
	TotalDownstream int           `json:"totalDownstream"`
	RiskScore       *RiskScore    `json:"riskScore,omitempty"`
	Impacted        []ImpactEntry `json:"impacted"`
}

// BlastRadius computes downstream packages impacted by targetID using an
// iterative BFS with head cursor, mark-on-enqueue, depth/node/timeout limits,
// shortest paths, and deterministic sorting (Depth ASC, SPDXID ASC).
func (g *Graph) BlastRadius(ctx context.Context, targetID string, opts BlastOptions) (*BlastResult, error) {
	if g == nil {
		return nil, errors.New("cannot compute blast radius on nil graph")
	}
	targetPkg, ok := g.Packages[targetID]
	if !ok {
		return nil, &TargetNotFoundError{Target: targetID}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}
	maxNodes := opts.MaxNodes
	if maxNodes <= 0 {
		maxNodes = DefaultMaxNodes
	}

	initCap := len(g.Reverse[targetID]) + 1
	if initCap < 16 {
		initCap = 16
	}
	visited := make(map[string]struct{}, initCap)
	visited[targetID] = struct{}{}
	depth := make(map[string]int, initCap)
	depth[targetID] = 0
	parent := make(map[string]string, initCap)
	queue := make([]string, 1, initCap)
	queue[0] = targetID
	head := 0

	impacted := make([]ImpactEntry, 0, initCap)
	directCount := 0
	transitiveCount := 0

	for head < len(queue) {
		if err := ctx.Err(); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return nil, fmt.Errorf("%w: blast radius timed out", ErrLimitExceeded)
			}
			return nil, err
		}

		node := queue[head]
		head++

		currDepth := depth[node]
		if opts.MaxDepth > 0 && currDepth >= opts.MaxDepth {
			continue
		}

		for _, next := range g.Reverse[node] {
			if _, seen := visited[next]; seen {
				continue
			}
			if len(visited) >= maxNodes {
				return nil, fmt.Errorf("%w: blast radius visited nodes exceeds max %d", ErrLimitExceeded, maxNodes)
			}
			visited[next] = struct{}{}
			nextDepth := currDepth + 1
			depth[next] = nextDepth
			parent[next] = node
			queue = append(queue, next)

			pkg := g.Packages[next]
			var purl string
			if purls := pkg.PURLs(); len(purls) > 0 {
				purl = purls[0]
			}
			isDirect := nextDepth == 1
			if isDirect {
				directCount++
			} else {
				transitiveCount++
			}
			impacted = append(impacted, ImpactEntry{
				SPDXID:       next,
				Name:         pkg.Name,
				Version:      pkg.VersionInfo,
				PURL:         purl,
				Depth:        nextDepth,
				Direct:       isDirect,
				ShortestPath: buildShortestPath(parent, targetID, next, nextDepth),
			})
		}
	}

	sort.Slice(impacted, func(i, j int) bool {
		if impacted[i].Depth != impacted[j].Depth {
			return impacted[i].Depth < impacted[j].Depth
		}
		return impacted[i].SPDXID < impacted[j].SPDXID
	})

	return &BlastResult{
		TargetID:        targetID,
		Target:          targetPkg,
		DirectCount:     directCount,
		TransitiveCount: transitiveCount,
		TotalDownstream: len(impacted),
		Impacted:        impacted,
	}, nil
}

func buildShortestPath(parent map[string]string, target, node string, nodeDepth int) []string {
	path := make([]string, nodeDepth+1)
	curr := node
	idx := nodeDepth
	for idx >= 0 {
		path[idx] = curr
		if curr == target {
			if idx == 0 {
				return path
			}
			return path[idx:]
		}
		p, ok := parent[curr]
		if !ok {
			return path[idx:]
		}
		curr = p
		idx--
	}
	return path
}

// DownstreamCounts computes direct, transitive, and total downstream counts
// without allocating parent maps or shortest-path slices (fast path for
// chokepoints and diff).
func (g *Graph) DownstreamCounts(ctx context.Context, targetID string, opts BlastOptions) (direct, transitive, total int, err error) {
	if g == nil {
		return 0, 0, 0, errors.New("cannot compute blast radius on nil graph")
	}
	if _, ok := g.Packages[targetID]; !ok {
		return 0, 0, 0, &TargetNotFoundError{Target: targetID}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}
	maxNodes := opts.MaxNodes
	if maxNodes <= 0 {
		maxNodes = DefaultMaxNodes
	}

	initCap := len(g.Reverse[targetID]) + 1
	if initCap < 16 {
		initCap = 16
	}
	visited := make(map[string]struct{}, initCap)
	visited[targetID] = struct{}{}
	type qItem struct {
		id    string
		depth int
	}
	queue := make([]qItem, 1, initCap)
	queue[0] = qItem{id: targetID, depth: 0}
	head := 0

	for head < len(queue) {
		if ctxErr := ctx.Err(); ctxErr != nil {
			if errors.Is(ctxErr, context.DeadlineExceeded) {
				return 0, 0, 0, fmt.Errorf("%w: blast radius timed out", ErrLimitExceeded)
			}
			return 0, 0, 0, ctxErr
		}
		curr := queue[head]
		head++
		if opts.MaxDepth > 0 && curr.depth >= opts.MaxDepth {
			continue
		}
		nextDepth := curr.depth + 1
		for _, next := range g.Reverse[curr.id] {
			if _, seen := visited[next]; seen {
				continue
			}
			if len(visited) >= maxNodes {
				return 0, 0, 0, fmt.Errorf("%w: blast radius visited nodes exceeds max %d", ErrLimitExceeded, maxNodes)
			}
			visited[next] = struct{}{}
			if nextDepth == 1 {
				direct++
			} else {
				transitive++
			}
			queue = append(queue, qItem{id: next, depth: nextDepth})
		}
	}
	return direct, transitive, direct + transitive, nil
}
