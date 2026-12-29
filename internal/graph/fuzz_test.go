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
	"encoding/json"
	"reflect"
	"testing"

	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

func FuzzBuildAndBlast(f *testing.F) {
	f.Add([]byte(`{"packages":[{"SPDXID":"a","name":"a"},{"SPDXID":"b","name":"b"}],"relationships":[{"spdxElementId":"b","relatedSpdxElement":"a","relationshipType":"DEPENDS_ON"}]}`), "a")
	f.Add([]byte(`{"packages":[{"SPDXID":"a","name":"dup"},{"SPDXID":"b","name":"dup"}],"relationships":[{"spdxElementId":"a","relatedSpdxElement":"a","relationshipType":"DEPENDS_ON"}]}`), "dup")
	f.Add([]byte(`{"packages":[],"relationships":[]}`), "")

	f.Fuzz(func(t *testing.T, raw []byte, target string) {
		var doc sbom.Document
		if err := json.Unmarshal(raw, &doc); err != nil {
			return
		}
		if len(doc.Packages) > 64 || len(doc.Relationships) > 256 {
			return
		}
		opts := BuildOptions{Scope: ScopeAll, MaxNodes: 64, MaxEdges: 256}
		g1, err1 := BuildGraph(&doc, opts)
		g2, err2 := BuildGraph(&doc, opts)
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("non-deterministic BuildGraph error: %v vs %v", err1, err2)
		}
		if err1 != nil {
			return
		}
		if !reflect.DeepEqual(g1.Adjacency, g2.Adjacency) || !reflect.DeepEqual(g1.Reverse, g2.Reverse) {
			t.Fatal("non-deterministic graph adjacency/reverse")
		}
		id, err := g1.ResolveTarget(target)
		if err != nil {
			return
		}
		r1, err1 := g1.BlastRadius(context.Background(), id, BlastOptions{MaxNodes: 64})
		r2, err2 := g2.BlastRadius(context.Background(), id, BlastOptions{MaxNodes: 64})
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("non-deterministic BlastRadius error: %v vs %v", err1, err2)
		}
		if err1 == nil && !reflect.DeepEqual(r1.Impacted, r2.Impacted) {
			t.Fatal("non-deterministic BlastRadius impacted slice")
		}
	})
}
