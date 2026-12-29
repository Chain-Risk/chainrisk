/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package sbom

import "testing"

func TestParseSPDX3JSONLD(t *testing.T) {
	input := `{
  "@context": "https://spdx.org/rdf/3.0.0/spdx-context.jsonld",
  "@graph": [
    {
      "type": "SpdxDocument",
      "spdxId": "urn:doc:1",
      "rootElement": ["urn:pkg:app"]
    },
    {
      "type": "software_Package",
      "spdxId": "urn:pkg:app",
      "name": "app",
      "software_packageVersion": "1.0.0"
    },
    {
      "type": "software_Package",
      "spdxId": "urn:pkg:zlib",
      "name": "zlib",
      "software_packageVersion": "1.3.1",
      "externalIdentifier": [
        {"externalIdentifierType": "packageUrl", "identifier": "pkg:generic/zlib@1.3.1"}
      ]
    },
    {
      "type": "Relationship",
      "relationshipType": "dependsOn",
      "from": "urn:pkg:app",
      "to": ["urn:pkg:zlib"]
    }
  ]
}`
	doc, err := ParseDocumentBytes([]byte(input), DefaultParseOptions())
	if err != nil {
		t.Fatalf("ParseDocumentBytes failed: %v", err)
	}
	if doc.Format != InputFormatSPDX3 {
		t.Fatalf("format = %q, want spdx3", doc.Format)
	}
	if len(doc.Packages) != 2 || len(doc.Relationships) != 1 || len(doc.RootIDs) != 1 {
		t.Fatalf("unexpected counts: pkg=%d rel=%d roots=%d", len(doc.Packages), len(doc.Relationships), len(doc.RootIDs))
	}
	if doc.Relationships[0].RelationshipType != "DEPENDS_ON" {
		t.Errorf("relType = %q, want DEPENDS_ON", doc.Relationships[0].RelationshipType)
	}
	if got := doc.Packages[1].PURLs(); len(got) != 1 || got[0] != "pkg:generic/zlib@1.3.1" {
		t.Errorf("purls = %v, want [pkg:generic/zlib@1.3.1]", got)
	}
}

func TestParseCycloneDX14GroupScopeAndNestedContains(t *testing.T) {
	input := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "metadata": {
    "component": {"bom-ref": "app", "name": "app", "version": "1.0.0"}
  },
  "components": [
    {
      "bom-ref": "core",
      "group": "@babel",
      "name": "core",
      "version": "7.24.0",
      "components": [
        {"bom-ref": "nested-opt", "name": "helper", "version": "0.1.0", "scope": "optional"}
      ]
    },
    {
      "bom-ref": "excl",
      "name": "unused",
      "version": "1.0.0",
      "scope": "excluded"
    }
  ],
  "dependencies": [
    {"ref": "app", "dependsOn": ["core", "nested-opt", "excl"]}
  ]
}`
	doc, err := ParseDocumentBytes([]byte(input), DefaultParseOptions())
	if err != nil {
		t.Fatalf("ParseDocumentBytes failed: %v", err)
	}
	if len(doc.Warnings) != 0 {
		t.Errorf("expected no warnings for CycloneDX 1.4, got %v", doc.Warnings)
	}
	if doc.Packages[1].Group != "@babel" {
		t.Errorf("group = %q, want @babel", doc.Packages[1].Group)
	}
	types := make(map[string]int)
	for _, r := range doc.Relationships {
		types[r.RelationshipType]++
	}
	if types["CONTAINS"] != 1 || types["OPTIONAL_DEPENDENCY_OF"] != 1 || types["EXCLUDED"] != 1 || types["DEPENDS_ON"] != 1 {
		t.Errorf("unexpected relationship types: %v", types)
	}
}
