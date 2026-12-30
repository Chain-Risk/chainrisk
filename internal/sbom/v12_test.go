/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package sbom

import (
	"strings"
	"testing"
)

func TestLicenseParsingSPDXAndCycloneDX(t *testing.T) {
	spdx := `{
		"spdxVersion": "SPDX-2.3",
		"packages": [
			{"SPDXID": "p1", "name": "a", "licenseConcluded": "Apache-2.0", "licenseDeclared": "NOASSERTION"},
			{"SPDXID": "p2", "name": "b", "licenseConcluded": "GPL-3.0-only", "licenseDeclared": "GPL-3.0-only"},
			{"SPDXID": "p3", "name": "c", "licenseConcluded": "NONE", "licenseDeclared": "MIT"}
		],
		"relationships": []
	}`
	doc, err := ParseDocumentReader(strings.NewReader(spdx), DefaultParseOptions())
	if err != nil {
		t.Fatalf("SPDX license parse failed: %v", err)
	}
	if len(doc.Packages[0].Licenses) != 1 || doc.Packages[0].Licenses[0] != "Apache-2.0" {
		t.Fatalf("unexpected p1 licenses: %v", doc.Packages[0].Licenses)
	}
	if len(doc.Packages[1].Licenses) != 1 || doc.Packages[1].Licenses[0] != "GPL-3.0-only" {
		t.Fatalf("expected deduplicated GPL-3.0-only, got %v", doc.Packages[1].Licenses)
	}
	if len(doc.Packages[2].Licenses) != 1 || doc.Packages[2].Licenses[0] != "MIT" {
		t.Fatalf("unexpected p3 licenses: %v", doc.Packages[2].Licenses)
	}

	cdx := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.6",
		"components": [
			{"bom-ref": "c1", "name": "expr-lib", "licenses": [{"expression": "MIT OR LGPL-2.1-only"}]},
			{"bom-ref": "c2", "name": "id-lib", "licenses": [{"license": {"id": "BSD-3-Clause"}}]},
			{"bom-ref": "c3", "name": "name-lib", "licenses": [{"license": {"name": "Custom Commercial"}}]}
		]
	}`
	cdxDoc, err := ParseDocumentReader(strings.NewReader(cdx), DefaultParseOptions())
	if err != nil {
		t.Fatalf("CDX license parse failed: %v", err)
	}
	if cdxDoc.Packages[0].Licenses[0] != "MIT OR LGPL-2.1-only" ||
		cdxDoc.Packages[1].Licenses[0] != "BSD-3-Clause" ||
		cdxDoc.Packages[2].Licenses[0] != "Custom Commercial" {
		t.Fatalf("unexpected CDX licenses: %+v", cdxDoc.Packages)
	}

	// Malformed licenses field.
	badCDX := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"x","name":"x","licenses":"bad"}]}`
	if _, err = ParseDocumentReader(strings.NewReader(badCDX), DefaultParseOptions()); err == nil {
		t.Fatal("expected error for non-array CycloneDX licenses")
	}
}
