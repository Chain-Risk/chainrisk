/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package sbom

import (
	"os"
	"path/filepath"
	"testing"
)

func FuzzParseDocument(f *testing.F) {
	seeds := []string{
		`{"spdxVersion":"SPDX-2.3","packages":[{"SPDXID":"a","name":"a"}],"relationships":[]}`,
		`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"a","name":"a","purl":"pkg:generic/a@1"}],"dependencies":[{"ref":"a","dependsOn":[]}]}`,
		`<?xml version="1.0"?><bom/>`,
		`{"packages":null}`,
		`{"packages":[],"x":{"k":1,"k":2}}`,
		`[]`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	opts := DefaultParseOptions()
	opts.MaxFileBytes = 64 << 10
	opts.MaxDepth = 32
	opts.MaxPackages = 200
	opts.MaxRelationships = 500
	opts.MaxIdentityStringLen = 512
	opts.MaxMetadataStringLen = 4096

	f.Fuzz(func(t *testing.T, data []byte) {
		doc1, err1 := ParseDocumentBytes(data, opts)
		doc2, err2 := ParseDocumentBytes(data, opts)
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("non-deterministic parse error: %v vs %v", err1, err2)
		}
		if err1 == nil && (len(doc1.Packages) != len(doc2.Packages) || len(doc1.Relationships) != len(doc2.Relationships)) {
			t.Fatalf("non-deterministic parse output lengths")
		}
	})
}

func TestAdversarialFixtures(t *testing.T) {
	base := "../../testdata/adversarial"
	expectErr := []string{
		"deep-nesting.json",
		"duplicate-keys.json",
		"invalid-utf8.json",
		"trailing-garbage.json",
	}
	for _, name := range expectErr {
		if _, err := ParseDocumentFile(filepath.Join(base, name), DefaultParseOptions()); err == nil {
			t.Errorf("expected error for adversarial fixture %s", name)
		}
	}

	expectOK := []string{
		"hostile-strings.json",
		"cycles.json",
		"self-edges.json",
		"diamond-blowup.json",
		"dangling-refs.json",
		"duplicate-edges.json",
		"colliding-names.json",
		"missing-deps.json",
	}
	for _, name := range expectOK {
		data, err := os.ReadFile(filepath.Join(base, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if _, err := ParseDocumentBytes(data, DefaultParseOptions()); err != nil {
			t.Errorf("expected fixture %s to parse into IR, got %v", name, err)
		}
	}
}
