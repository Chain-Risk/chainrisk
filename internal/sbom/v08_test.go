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
	"strings"
	"testing"
)

func TestParseDocumentFileAndSPDX3EdgeCases(t *testing.T) {
	dir := t.TempDir()
	spdxPath := filepath.Join(dir, "sample.spdx.json")
	content := `{"spdxVersion":"SPDX-2.3","packages":[{"SPDXID":"p1","name":"a","versionInfo":"1.0"}],"relationships":[]}`
	if err := os.WriteFile(spdxPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	// RootDir + relative path + NoFollow.
	po := DefaultParseOptions()
	po.RootDir = dir
	po.NoFollow = true
	doc, err := ParseDocumentFile("sample.spdx.json", po)
	if err != nil || doc.Format != InputFormatSPDX {
		t.Fatalf("ParseDocumentFile with RootDir failed: %v", err)
	}
	if _, err = ParseDocumentFile(spdxPath, po); err == nil {
		t.Fatal("expected error for abs path with RootDir")
	}
	if _, err = ParseDocumentFile("../escape.json", po); err == nil {
		t.Fatal("expected error for escaping path with RootDir")
	}
	if _, err = ParseDocumentFile("missing.json", po); err == nil {
		t.Fatal("expected error for missing file")
	}
	if _, err = ParseDocumentFile(dir, DefaultParseOptions()); err == nil {
		t.Fatal("expected error for directory")
	}

	// Symlink refused with NoFollow.
	link := filepath.Join(dir, "link.json")
	if err = os.Symlink(spdxPath, link); err == nil {
		if _, err = ParseDocumentFile("link.json", po); err == nil {
			t.Fatal("expected symlink refusal with NoFollow")
		}
	}

	// SPDX 3.0 edge cases: missing @graph, duplicate keys, empty, trailing token, non-object.
	for _, raw := range []string{
		`[]`,
		`{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld"} {}`,
		`{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[],"@graph":[]}`,
		`{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":"not-array"}`,
	} {
		if _, err = parseSPDX3Bytes([]byte(raw), DefaultParseOptions()); err == nil {
			t.Fatalf("expected SPDX 3.0 parse error for %s", raw)
		}
	}

	// Valid SPDX 3.0 with rootElement, package, externalIdentifier, and devToolOf relationship.
	validSPDX3 := `{
		"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
		"@graph": [
			{"type": "SpdxDocument", "spdxId": "doc1", "rootElement": ["pkg-app"]},
			{"type": "software_Package", "spdxId": "pkg-app", "name": "app", "software_packageVersion": "1.0.0", "externalIdentifier": [{"externalIdentifierType": "packageUrl", "identifier": "pkg:npm/app@1.0.0"}]},
			{"type": "software_Package", "spdxId": "pkg-lint", "name": "eslint", "software_packageVersion": "9.0.0"},
			{"type": "Relationship", "from": "pkg-lint", "to": ["pkg-app"], "relationshipType": "devToolOf"}
		]
	}`
	doc3, err := ParseDocumentReader(strings.NewReader(validSPDX3), DefaultParseOptions())
	if err != nil {
		t.Fatalf("valid SPDX 3.0 failed: %v", err)
	}
	if len(doc3.Packages) != 2 || len(doc3.RootIDs) != 1 || len(doc3.Relationships) != 1 || doc3.Relationships[0].RelationshipType != "DEV_TOOL_OF" {
		t.Fatalf("unexpected SPDX 3.0 doc: %+v", doc3)
	}
}
