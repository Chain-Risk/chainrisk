/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package sbom

import (
	"errors"
	"strings"
	"testing"
)

func TestParseCycloneDXFixtures(t *testing.T) {
	doc, err := ParseDocumentFile("../../testdata/sample-cdx-1.6.json", DefaultParseOptions())
	if err != nil {
		t.Fatalf("sample-cdx-1.6.json failed: %v", err)
	}
	if doc.Format != InputFormatCycloneDX || doc.SpecVersion != "1.6" {
		t.Errorf("unexpected format/spec: %s / %s", doc.Format, doc.SpecVersion)
	}
	if len(doc.Packages) != 3 || len(doc.Relationships) != 2 || len(doc.RootIDs) != 1 || doc.RootIDs[0] != "app-root" {
		t.Errorf("unexpected doc counts: pkg=%d rel=%d roots=%v", len(doc.Packages), len(doc.Relationships), doc.RootIDs)
	}
	if got := doc.Packages[1].PURLs(); len(got) != 1 || got[0] != "pkg:generic/protobuf@4.25.0" {
		t.Errorf("unexpected purl: %v", got)
	}

	// Nested components + synthetic bom-ref warning.
	nested, err := ParseDocumentFile("../../testdata/cdx-nested.json", DefaultParseOptions())
	if err != nil {
		t.Fatalf("cdx-nested.json failed: %v", err)
	}
	if len(nested.Packages) != 3 || len(nested.Warnings) != 1 || !strings.Contains(nested.Warnings[0], "cdx-gen-000001") {
		t.Errorf("unexpected nested doc: pkg=%d warnings=%v", len(nested.Packages), nested.Warnings)
	}

	// Duplicate bom-ref rejected.
	if _, err := ParseDocumentFile("../../testdata/cdx-dup-bomref.json", DefaultParseOptions()); err == nil || !strings.Contains(err.Error(), "duplicate CycloneDX bom-ref") {
		t.Errorf("expected duplicate bom-ref error, got %v", err)
	}

	// CycloneDX 1.7 dangling dependency parsed into IR (handled by graph diagnostics).
	dangling, err := ParseDocumentFile("../../testdata/cdx-dangling.json", DefaultParseOptions())
	if err != nil {
		t.Fatalf("cdx-dangling.json failed: %v", err)
	}
	if dangling.SpecVersion != "1.7" || len(dangling.Relationships) != 1 {
		t.Errorf("unexpected dangling doc: spec=%s rels=%d", dangling.SpecVersion, len(dangling.Relationships))
	}

	// XML rejected with JSON-only hint.
	if _, err := ParseDocumentFile("../../testdata/sample.xml", DefaultParseOptions()); err == nil || !strings.Contains(err.Error(), "JSON") {
		t.Errorf("expected XML JSON-only hint error, got %v", err)
	}

	// Unknown JSON object rejected.
	if _, err := ParseDocumentBytes([]byte(`{"hello":"world"}`), DefaultParseOptions()); err == nil {
		t.Error("expected error for unrecognized JSON")
	}

	// Explicit --input-format mismatch rejected.
	opts := DefaultParseOptions()
	opts.InputFormat = InputFormatCycloneDX
	if _, err := ParseDocumentFile("../../testdata/sample.json", opts); err == nil {
		t.Error("expected error parsing SPDX with InputFormatCycloneDX")
	}

	// Duplicate keys and depth cap enforced on CycloneDX too.
	if _, err := ParseDocumentBytes([]byte(`{"bomFormat":"CycloneDX","bomFormat":"CycloneDX","specVersion":"1.6"}`), DefaultParseOptions()); err == nil {
		t.Error("expected duplicate key error in CycloneDX")
	}
	deep := `{"bomFormat":"CycloneDX","specVersion":"1.6","extra":` + strings.Repeat("[", 70) + strings.Repeat("]", 70) + `}`
	if _, err := ParseDocumentBytes([]byte(deep), DefaultParseOptions()); !errors.Is(err, ErrLimitExceeded) {
		t.Errorf("expected ErrLimitExceeded for deep CycloneDX JSON, got %v", err)
	}
}
