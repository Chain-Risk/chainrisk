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
	"math/bits"
)

const bitsetChunkWords = 16 // 1024 nodes per pass (128 bytes per SCC)

type reachCounts struct {
	direct     int
	transitive int
	total      int
}

// allDownstreamCounts computes exact (direct, transitive, total) downstream
// impact counts for every node using SCC condensation and chunked 1024-bit
// dynamic programming in topological order.
// Peak bitset memory is bounded to ~128 bytes * numSCCs.
func (g *Graph) allDownstreamCounts(ctx context.Context, opts BlastOptions) (map[string]reachCounts, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}

	ids := g.SortedIDs()
	n := len(ids)
	out := make(map[string]reachCounts, n)
	if n == 0 {
		return out, nil
	}

	idIdx := make(map[string]int, n)
	for i, id := range ids {
		idIdx[id] = i
	}

	// Build integer adjacency over g.Reverse (downstream propagation direction).
	revAdj := make([][]int, n)
	for i, id := range ids {
		revs := g.Reverse[id]
		if len(revs) == 0 {
			continue
		}
		adj := make([]int, 0, len(revs))
		for _, r := range revs {
			if j, ok := idIdx[r]; ok {
				adj = append(adj, j)
			}
		}
		revAdj[i] = adj
	}

	// Iterative Tarjan SCC condensation. Pop order ensures every edge s -> t
	// between distinct SCCs satisfies t < s (t is already computed before s).
	sccOf, sccMembers, sccAdj := condenseSCC(n, revAdj)
	numSCC := len(sccMembers)
	totals := make([]int, n)

	const chunkBits = bitsetChunkWords * 64
	bitset := make([]uint64, numSCC*bitsetChunkWords)

	for lo := 0; lo < n; lo += chunkBits {
		if ctxErr := ctx.Err(); ctxErr != nil {
			if errors.Is(ctxErr, context.DeadlineExceeded) {
				return nil, fmt.Errorf("%w: chokepoints timed out", ErrLimitExceeded)
			}
			return nil, ctxErr
		}
		clear(bitset)
		hi := lo + chunkBits
		if hi > n {
			hi = n
		}
		for node := lo; node < hi; node++ {
			off := node - lo
			s := sccOf[node]
			bitset[s*bitsetChunkWords+off/64] |= uint64(1) << uint(off%64)
		}
		for s := 0; s < numSCC; s++ {
			sBase := s * bitsetChunkWords
			for _, t := range sccAdj[s] {
				tBase := t * bitsetChunkWords
				for w := 0; w < bitsetChunkWords; w++ {
					bitset[sBase+w] |= bitset[tBase+w]
				}
			}
			cnt := 0
			for w := 0; w < bitsetChunkWords; w++ {
				cnt += bits.OnesCount64(bitset[sBase+w])
			}
			if cnt == 0 {
				continue
			}
			for _, u := range sccMembers[s] {
				totals[u] += cnt
			}
		}
	}

	for i, id := range ids {
		tot := totals[i] - 1 // exclude self
		if tot < 0 {
			tot = 0
		}
		dir := len(g.Reverse[id])
		tr := tot - dir
		if tr < 0 {
			tr = 0
		}
		out[id] = reachCounts{
			direct:     dir,
			transitive: tr,
			total:      tot,
		}
	}
	return out, nil
}

func condenseSCC(n int, adj [][]int) (sccOf []int, sccMembers [][]int, sccAdj [][]int) {
	index := 0
	indices := make([]int, n)
	lowlink := make([]int, n)
	onStack := make([]bool, n)
	for i := range indices {
		indices[i] = -1
	}
	sccOf = make([]int, n)
	var tarjan []int

	type frame struct {
		u    int
		next int
	}

	for start := 0; start < n; start++ {
		if indices[start] != -1 {
			continue
		}
		call := []frame{{u: start}}
		indices[start] = index
		lowlink[start] = index
		index++
		tarjan = append(tarjan, start)
		onStack[start] = true

		for len(call) > 0 {
			top := &call[len(call)-1]
			if top.next < len(adj[top.u]) {
				w := adj[top.u][top.next]
				top.next++
				if indices[w] == -1 {
					indices[w] = index
					lowlink[w] = index
					index++
					tarjan = append(tarjan, w)
					onStack[w] = true
					call = append(call, frame{u: w})
				} else if onStack[w] && indices[w] < lowlink[top.u] {
					lowlink[top.u] = indices[w]
				}
				continue
			}

			u := top.u
			call = call[:len(call)-1]
			if len(call) > 0 {
				p := call[len(call)-1].u
				if lowlink[u] < lowlink[p] {
					lowlink[p] = lowlink[u]
				}
			}
			if lowlink[u] == indices[u] {
				sid := len(sccMembers)
				var members []int
				for {
					w := tarjan[len(tarjan)-1]
					tarjan = tarjan[:len(tarjan)-1]
					onStack[w] = false
					sccOf[w] = sid
					members = append(members, w)
					if w == u {
						break
					}
				}
				sccMembers = append(sccMembers, members)
			}
		}
	}

	numSCC := len(sccMembers)
	sccAdj = make([][]int, numSCC)
	seen := make(map[int]int, 64)
	for s := 0; s < numSCC; s++ {
		for _, u := range sccMembers[s] {
			for _, v := range adj[u] {
				t := sccOf[v]
				if t != s && seen[t] != s+1 {
					seen[t] = s + 1
					sccAdj[s] = append(sccAdj[s], t)
				}
			}
		}
	}
	return sccOf, sccMembers, sccAdj
}
