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

func TestInputFormatsAndReaderPaths(t *testing.T) {
	for _, valid := range []string{"", "auto", "spdx", "spdx3", "cyclonedx"} {
		if _, err := ParseInputFormat(valid); err != nil {
			t.Fatalf("unexpected error for format %q: %v", valid, err)
		}
	}
	if _, err := ParseInputFormat("xml"); err == nil {
		t.Fatal("expected error for invalid format xml")
	}
	var nilSBOM *SBOM
	if nilSBOM.ToDocument() != nil {
		t.Fatal("expected nil ToDocument for nil SBOM")
	}

	spdx := `{"spdxVersion":"SPDX-2.3","packages":[{"SPDXID":"p1","name":"a","versionInfo":"1.0"}],"relationships":[]}`
	doc, err := ParseDocumentReader(strings.NewReader(spdx), DefaultParseOptions())
	if err != nil || doc.Format != InputFormatSPDX || len(doc.Packages) != 1 {
		t.Fatalf("ParseDocumentReader spdx failed: %v", err)
	}

	// Test forced format mismatch and XML rejection via reader.
	po := DefaultParseOptions()
	po.InputFormat = InputFormatCycloneDX
	if _, err := ParseDocumentReader(strings.NewReader(spdx), po); err == nil {
		t.Fatal("expected format mismatch error")
	}
	if _, err := ParseDocumentReader(strings.NewReader("<bom/>"), DefaultParseOptions()); err == nil {
		t.Fatal("expected XML rejection")
	}

	// SPDX 3.0 relationship normalization coverage.
	for _, tc := range []struct {
		in, want string
	}{
		{"dependsOn", "DEPENDS_ON"},
		{"dependencyOf", "DEPENDENCY_OF"},
		{"contains", "CONTAINS"},
		{"buildDependencyOf", "BUILD_DEPENDENCY_OF"},
		{"devDependencyOf", "DEV_DEPENDENCY_OF"},
		{"devToolOf", "DEV_TOOL_OF"},
		{"optionalDependencyOf", "OPTIONAL_DEPENDENCY_OF"},
		{"staticLink", "STATIC_LINK"},
		{"dynamicLink", "DYNAMIC_LINK"},
		{"customType", "CUSTOMTYPE"},
	} {
		if got := normalizeSPDX3RelType(tc.in); got != tc.want {
			t.Fatalf("normalizeSPDX3RelType(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// CycloneDX with metadata, nested components, services, and unknown fields skipped.
	cdx := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.6",
		"serialNumber": "urn:uuid:11111111-1111-1111-1111-111111111111",
		"metadata": {"timestamp":"2026-01-01T00:00:00Z","component":{"bom-ref":"root","name":"root","group":"acme","version":"1.0.0","purl":"pkg:npm/@acme/root@1.0.0"}},
		"components": [
			{"bom-ref":"parent","name":"parent","version":"1.0.0","components":[{"bom-ref":"child","name":"child","version":"1.0.0","scope":"optional"}]}
		],
		"services": [
			{"bom-ref":"svc","name":"gateway","group":"acme","version":"2.0.0","purl":"pkg:oci/gateway@2.0.0"}
		],
		"dependencies": [
			{"ref":"root","dependsOn":["parent","svc"]},
			{"ref":"parent","dependsOn":["child"]}
		]
	}`
	cdxDoc, err := ParseDocumentReader(strings.NewReader(cdx), DefaultParseOptions())
	if err != nil {
		t.Fatalf("ParseDocumentReader cdx failed: %v", err)
	}
	if len(cdxDoc.Packages) != 4 || len(cdxDoc.RootIDs) != 1 || cdxDoc.RootIDs[0] != "root" {
		t.Fatalf("unexpected cdx doc: pkgs=%d roots=%v", len(cdxDoc.Packages), cdxDoc.RootIDs)
	}
}
