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
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseSBOM(t *testing.T) {
	sbom, err := ParseSBOM("../../testdata/sample.json")
	if err != nil {
		t.Fatalf("Expected no errors, got: %v", err)
	}
	if len(sbom.Packages) != 3 {
		t.Fatalf("expected 3 packages, got %d", len(sbom.Packages))
	}
	if len(sbom.Relationships) != 2 {
		t.Fatalf("expected 2 relationships, got %d", len(sbom.Relationships))
	}
}

func TestParseSBOMSPDX23FieldsAndLargeMetadata(t *testing.T) {
	largeLicense := strings.Repeat("A", 128<<10) // 128 KiB > 4096 identity cap, < 1 MiB metadata cap
	raw := `{
  "spdxVersion": "SPDX-2.3",
  "dataLicense": "CC0-1.0",
  "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: test"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-zlib",
      "name": "zlib",
      "versionInfo": "1.3.1",
      "spdxid": "ignored-lowercase",
      "licenseConcluded": "Zlib",
      "externalRefs": [
        {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:generic/zlib@1.3.1"},
        {"referenceCategory": "OTHER", "referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:zlib:zlib:1.3.1:*:*:*:*:*:*:*"}
      ]
    }
  ],
  "hasExtractedLicensingInfos": [
    {"licenseId": "LicenseRef-big", "extractedText": "` + largeLicense + `"}
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-app", "relatedSpdxElement": "SPDXRef-zlib", "relationshipType": "DEPENDS_ON"}
  ]
}`

	doc, err := ParseSBOMBytes([]byte(raw), DefaultParseOptions())
	if err != nil {
		t.Fatalf("ParseSBOMBytes failed: %v", err)
	}
	if doc.SPDXVersion != "SPDX-2.3" {
		t.Errorf("spdxVersion = %q, want SPDX-2.3", doc.SPDXVersion)
	}
	if len(doc.Packages) != 1 {
		t.Fatalf("packages = %d, want 1", len(doc.Packages))
	}
	pkg := doc.Packages[0]
	if pkg.SPDXID != "SPDXRef-zlib" || pkg.VersionInfo != "1.3.1" {
		t.Errorf("unexpected pkg: %+v", pkg)
	}
	purls := pkg.PURLs()
	if len(purls) != 1 || purls[0] != "pkg:generic/zlib@1.3.1" {
		t.Errorf("unexpected purls: %v", purls)
	}
}

func TestParseSBOMReaderAndLimits(t *testing.T) {
	valid := `{"packages":[{"SPDXID":"SPDXRef-a","name":"a"}],"relationships":[]}`
	doc, err := ParseSBOMReader(strings.NewReader(valid), DefaultParseOptions())
	if err != nil {
		t.Fatalf("ParseSBOMReader failed: %v", err)
	}
	if len(doc.Packages) != 1 {
		t.Fatalf("got %d packages, want 1", len(doc.Packages))
	}

	opts := DefaultParseOptions()
	opts.MaxFileBytes = 16
	_, err = ParseSBOMReader(strings.NewReader(valid), opts)
	if !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded, got %v", err)
	}

	opts = DefaultParseOptions()
	opts.MaxIdentityStringLen = 4
	_, err = ParseSBOMBytes([]byte(`{"packages":[{"SPDXID":"SPDXRef-toolong","name":"a"}]}`), opts)
	if !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for identity string, got %v", err)
	}

	opts = DefaultParseOptions()
	opts.MaxMetadataStringLen = 8
	_, err = ParseSBOMBytes([]byte(`{"packages":[],"licenseText":"123456789"}`), opts)
	if !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for metadata string, got %v", err)
	}

	opts = DefaultParseOptions()
	opts.MaxPackages = 1
	_, err = ParseSBOMBytes([]byte(`{"packages":[{"SPDXID":"a","name":"a"},{"SPDXID":"b","name":"b"}]}`), opts)
	if !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for max packages, got %v", err)
	}

	opts = DefaultParseOptions()
	opts.MaxRelationships = 1
	_, err = ParseSBOMBytes([]byte(`{"packages":[],"relationships":[{"spdxElementId":"a","relatedSpdxElement":"b","relationshipType":"DEPENDS_ON"},{"spdxElementId":"b","relatedSpdxElement":"c","relationshipType":"DEPENDS_ON"}]}`), opts)
	if !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for max relationships, got %v", err)
	}
}

func TestParseSBOMValidationErrors(t *testing.T) {
	deep := `{"packages":[],"x":` + strings.Repeat("[", 70) + strings.Repeat("]", 70) + `}`
	tests := []struct {
		name      string
		data      []byte
		wantLimit bool
	}{
		{name: "deep nesting", data: []byte(deep), wantLimit: true},
		{name: "duplicate root key", data: []byte(`{"packages":[],"packages":[]}`)},
		{name: "duplicate package key", data: []byte(`{"packages":[{"SPDXID":"a","SPDXID":"b","name":"x"}]}`)},
		{name: "duplicate relationship key", data: []byte(`{"packages":[],"relationships":[{"spdxElementId":"a","spdxElementId":"b"}]}`)},
		{name: "duplicate nested metadata key", data: []byte(`{"packages":[],"meta":{"k":1,"k":2}}`)},
		{name: "invalid UTF-8", data: []byte("{\"packages\":[],\"x\":\"\xff\"}")},
		{name: "trailing garbage", data: []byte(`{"packages":[]} trailing`)},
		{name: "null root", data: []byte(`null`)},
		{name: "array root", data: []byte(`[]`)},
		{name: "missing packages", data: []byte(`{"spdxVersion":"SPDX-2.3"}`)},
		{name: "null packages", data: []byte(`{"packages":null}`)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseSBOMBytes(tc.data, DefaultParseOptions())
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if tc.wantLimit && !errors.Is(err, ErrLimitExceeded) {
				t.Fatalf("expected ErrLimitExceeded, got %v", err)
			}
		})
	}
}

func TestParseSBOMFileSafety(t *testing.T) {
	dir := t.TempDir()
	valid := []byte(`{"packages":[{"SPDXID":"SPDXRef-a","name":"a"}]}`)
	goodPath := filepath.Join(dir, "good.json")
	if err := os.WriteFile(goodPath, valid, 0o600); err != nil {
		t.Fatal(err)
	}

	// Directory rejected by IsRegular check.
	if _, err := ParseSBOMFile(dir, DefaultParseOptions()); err == nil {
		t.Error("expected error when opening directory")
	}

	// Oversized file returns ErrLimitExceeded.
	opts := DefaultParseOptions()
	opts.MaxFileBytes = 10
	if _, err := ParseSBOMFile(goodPath, opts); !errors.Is(err, ErrLimitExceeded) {
		t.Errorf("expected ErrLimitExceeded, got %v", err)
	}

	// RootDir allows relative path inside root and blocks traversal.
	opts = DefaultParseOptions()
	opts.RootDir = dir
	if _, err := ParseSBOMFile("good.json", opts); err != nil {
		t.Errorf("expected valid relative read in RootDir, got %v", err)
	}
	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outside, valid, 0o600); err != nil {
		t.Fatal(err)
	}
	relEscape, err := filepath.Rel(dir, outside)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSBOMFile(relEscape, opts); err == nil {
		t.Error("expected error for root-dir traversal")
	}

	// Symlink rejected when NoFollow is true (or inside RootDir).
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "link.json")
		if err := os.Symlink(goodPath, link); err != nil {
			t.Fatal(err)
		}
		nfOpts := DefaultParseOptions()
		nfOpts.NoFollow = true
		if _, err := ParseSBOMFile(link, nfOpts); err == nil {
			t.Error("expected error for symlink with NoFollow")
		}
		// Allowed when NoFollow is false and not escaping RootDir.
		if _, err := ParseSBOMFile(link, DefaultParseOptions()); err != nil {
			t.Errorf("expected symlink allowed when NoFollow=false, got %v", err)
		}
		// Symlink escaping RootDir rejected.
		escapeLink := filepath.Join(dir, "escape.json")
		if err := os.Symlink(outside, escapeLink); err != nil {
			t.Fatal(err)
		}
		rootOpts := DefaultParseOptions()
		rootOpts.RootDir = dir
		if _, err := ParseSBOMFile("escape.json", rootOpts); err == nil {
			t.Error("expected error for symlink escaping RootDir")
		}
	}
}
