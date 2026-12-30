/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/
package sbom

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"
)

// Default parsing resource bounds.
const (
	DefaultMaxFileBytes         int64 = 64 << 20 // 64 MiB
	DefaultMaxDepth             int   = 64
	DefaultMaxPackages          int   = 250_000
	DefaultMaxRelationships     int   = 1_000_000
	DefaultMaxIdentityStringLen int   = 4096
	DefaultMaxMetadataStringLen int   = 1 << 20 // 1 MiB
)

// ErrLimitExceeded is returned (wrapped) when an input exceeds configured bounds.
var ErrLimitExceeded = errors.New("limit exceeded")

// ParseOptions configures bounded, strict SBOM reading and decoding.
type ParseOptions struct {
	MaxFileBytes         int64
	MaxDepth             int
	MaxPackages          int
	MaxRelationships     int
	MaxIdentityStringLen int
	MaxMetadataStringLen int
	RootDir              string
	NoFollow             bool
	InputFormat          InputFormat
}

// DefaultParseOptions returns the default conservative parsing limits.
func DefaultParseOptions() ParseOptions {
	return ParseOptions{
		MaxFileBytes:         DefaultMaxFileBytes,
		MaxDepth:             DefaultMaxDepth,
		MaxPackages:          DefaultMaxPackages,
		MaxRelationships:     DefaultMaxRelationships,
		MaxIdentityStringLen: DefaultMaxIdentityStringLen,
		MaxMetadataStringLen: DefaultMaxMetadataStringLen,
		InputFormat:          InputFormatAuto,
	}
}

func (o ParseOptions) withDefaults() ParseOptions {
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = DefaultMaxFileBytes
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = DefaultMaxDepth
	}
	if o.MaxPackages <= 0 {
		o.MaxPackages = DefaultMaxPackages
	}
	if o.MaxRelationships <= 0 {
		o.MaxRelationships = DefaultMaxRelationships
	}
	if o.MaxIdentityStringLen <= 0 {
		o.MaxIdentityStringLen = DefaultMaxIdentityStringLen
	}
	if o.MaxMetadataStringLen <= 0 {
		o.MaxMetadataStringLen = DefaultMaxMetadataStringLen
	}
	if o.InputFormat == "" {
		o.InputFormat = InputFormatAuto
	}
	return o
}

func limitError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrLimitExceeded, fmt.Sprintf(format, args...))
}

// ParseSBOM reads and strictly parses an SPDX 2.3 JSON file with default options.
func ParseSBOM(file string) (*SBOM, error) {
	return ParseSBOMFile(file, DefaultParseOptions())
}

// ParseDocumentFile reads file safely and parses it into the unified Document IR.
func ParseDocumentFile(file string, opts ParseOptions) (*Document, error) {
	opts = opts.withDefaults()

	var root *os.Root
	if opts.RootDir != "" {
		r, err := os.OpenRoot(opts.RootDir)
		if err != nil {
			return nil, fmt.Errorf("open root dir: %w", err)
		}
		defer func() { _ = r.Close() }()
		root = r
	}

	f, err := openFileRead(file, opts.NoFollow, root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("input %q is not a regular file", file)
	}
	if info.Size() > opts.MaxFileBytes {
		return nil, limitError("file size %d bytes exceeds max %d bytes", info.Size(), opts.MaxFileBytes)
	}

	data, err := readBounded(f, opts.MaxFileBytes)
	if err != nil {
		return nil, err
	}
	return ParseDocumentBytes(data, opts)
}

// ParseDocumentReader reads a bounded SBOM stream (e.g. stdin "-") and parses
// it into the unified Document IR.
func ParseDocumentReader(r io.Reader, opts ParseOptions) (*Document, error) {
	opts = opts.withDefaults()
	data, err := readBounded(r, opts.MaxFileBytes)
	if err != nil {
		return nil, err
	}
	return ParseDocumentBytes(data, opts)
}

// ParseDocumentBytes detects or enforces the SBOM format (SPDX 2.3 or CycloneDX
// 1.5-1.7 JSON), rejects XML inputs clearly, and parses into the unified IR.
func ParseDocumentBytes(data []byte, opts ParseOptions) (*Document, error) {
	opts = opts.withDefaults()
	if int64(len(data)) > opts.MaxFileBytes {
		return nil, limitError("input exceeds max %d bytes", opts.MaxFileBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("invalid UTF-8 in SBOM input")
	}

	trimmed := bytes.TrimLeft(data, " \t\r\n")
	if len(trimmed) == 0 {
		return nil, errors.New("empty SBOM input")
	}
	if trimmed[0] == '<' {
		return nil, errors.New("XML SBOM input is not supported; please provide JSON (SPDX 2.3 or CycloneDX 1.5-1.7)")
	}

	format, err := ParseInputFormat(string(opts.InputFormat))
	if err != nil {
		return nil, err
	}
	if format == InputFormatAuto {
		format, err = detectJSONFormat(data, opts)
		if err != nil {
			return nil, err
		}
	}

	switch format {
	case InputFormatCycloneDX:
		return parseCycloneDXBytes(data, opts)
	case InputFormatSPDX3:
		return parseSPDX3Bytes(data, opts)
	case InputFormatSPDX:
		spdxDoc, err := ParseSBOMBytes(data, opts)
		if err != nil {
			return nil, err
		}
		return spdxDoc.ToDocument(), nil
	default:
		return nil, fmt.Errorf("unsupported input format %q", format)
	}
}

func detectJSONFormat(data []byte, opts ParseOptions) (InputFormat, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return "", fmt.Errorf("invalid JSON: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return "", errors.New("SBOM JSON root must be an object")
	}

	seen := make(map[string]struct{})
	hasSPDX := false
	hasGraph := false
	for dec.More() {
		key, err := nextObjectKey(dec, seen)
		if err != nil {
			return "", err
		}
		switch key {
		case "bomFormat":
			s, err := readString(dec, opts.MaxIdentityStringLen, "bomFormat")
			if err != nil {
				return "", err
			}
			if s == "CycloneDX" {
				return InputFormatCycloneDX, nil
			}
			return "", fmt.Errorf("unsupported bomFormat %q (expected CycloneDX)", s)
		case "@graph":
			hasGraph = true
			if err := skipValue(dec, opts, 2); err != nil {
				return "", err
			}
		case "spdxVersion", "packages":
			hasSPDX = true
			if err := skipValue(dec, opts, 2); err != nil {
				return "", err
			}
		default:
			if err := skipValue(dec, opts, 2); err != nil {
				return "", err
			}
		}
	}
	if hasGraph {
		return InputFormatSPDX3, nil
	}
	if hasSPDX {
		return InputFormatSPDX, nil
	}
	return "", errors.New("unrecognized SBOM JSON format (expected SPDX 2.3, SPDX 3.0 JSON-LD, or CycloneDX 1.4-1.7 JSON)")
}

// ParseSBOMFile opens file safely (optional root confinement and no-follow),
// verifies it is a regular file on the open descriptor, reads at most
// opts.MaxFileBytes, and decodes strictly as SPDX 2.3 JSON.
func ParseSBOMFile(file string, opts ParseOptions) (*SBOM, error) {
	opts = opts.withDefaults()

	var root *os.Root
	if opts.RootDir != "" {
		r, err := os.OpenRoot(opts.RootDir)
		if err != nil {
			return nil, fmt.Errorf("open root dir: %w", err)
		}
		defer func() { _ = r.Close() }()
		root = r
	}

	f, err := openFileRead(file, opts.NoFollow, root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("input %q is not a regular file", file)
	}
	if info.Size() > opts.MaxFileBytes {
		return nil, limitError("file size %d bytes exceeds max %d bytes", info.Size(), opts.MaxFileBytes)
	}

	data, err := readBounded(f, opts.MaxFileBytes)
	if err != nil {
		return nil, err
	}
	return ParseSBOMBytes(data, opts)
}

// ParseSBOMReader reads a bounded SBOM stream (e.g. stdin "-") and decodes it
// strictly as SPDX 2.3 JSON. Regular-file checks are intentionally skipped for streams.
func ParseSBOMReader(r io.Reader, opts ParseOptions) (*SBOM, error) {
	opts = opts.withDefaults()
	data, err := readBounded(r, opts.MaxFileBytes)
	if err != nil {
		return nil, err
	}
	return ParseSBOMBytes(data, opts)
}

func readBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, limitError("input exceeds max %d bytes", maxBytes)
	}
	return data, nil
}

// ParseSBOMBytes validates UTF-8 and strictly decodes SPDX 2.3 JSON bytes with
// duplicate-key rejection, depth/count/string caps, and exact case-sensitive
// field matching for retained keys.
func ParseSBOMBytes(data []byte, opts ParseOptions) (*SBOM, error) {
	opts = opts.withDefaults()
	if int64(len(data)) > opts.MaxFileBytes {
		return nil, limitError("input exceeds max %d bytes", opts.MaxFileBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("invalid UTF-8 in SBOM input")
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("SBOM JSON root must be an object")
	}

	doc := &SBOM{}
	hasPackages := false
	seen := make(map[string]struct{})

	for dec.More() {
		key, err := nextObjectKey(dec, seen)
		if err != nil {
			return nil, err
		}

		switch key {
		case "spdxVersion":
			s, err := readString(dec, opts.MaxIdentityStringLen, "spdxVersion")
			if err != nil {
				return nil, err
			}
			doc.SPDXVersion = s
		case "packages":
			hasPackages = true
			pkgs, err := readPackages(dec, opts, 2)
			if err != nil {
				return nil, err
			}
			doc.Packages = pkgs
		case "relationships":
			rels, err := readRelationships(dec, opts, 2)
			if err != nil {
				return nil, err
			}
			doc.Relationships = rels
		default:
			if err := skipValue(dec, opts, 2); err != nil {
				return nil, err
			}
		}
	}

	if err := expectDelim(dec, '}'); err != nil {
		return nil, err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("invalid trailing JSON: %w", err)
		}
		return nil, fmt.Errorf("unexpected trailing JSON token: %v", tok)
	}
	if !hasPackages {
		return nil, errors.New("SPDX SBOM missing required 'packages' array")
	}

	return doc, nil
}

func readPackages(dec *json.Decoder, opts ParseOptions, depth int) ([]Package, error) {
	if depth > opts.MaxDepth {
		return nil, limitError("JSON nesting depth exceeds max %d", opts.MaxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '[' {
		return nil, errors.New("SPDX 'packages' must be a non-null JSON array")
	}

	pkgs := make([]Package, 0)
	for dec.More() {
		if len(pkgs) >= opts.MaxPackages {
			return nil, limitError("package count exceeds max %d", opts.MaxPackages)
		}
		pkg, err := readPackage(dec, opts, depth+1)
		if err != nil {
			return nil, err
		}
		pkgs = append(pkgs, pkg)
	}
	if err := expectDelim(dec, ']'); err != nil {
		return nil, err
	}
	return pkgs, nil
}

func readPackage(dec *json.Decoder, opts ParseOptions, depth int) (Package, error) {
	if depth > opts.MaxDepth {
		return Package{}, limitError("JSON nesting depth exceeds max %d", opts.MaxDepth)
	}
	if err := expectDelim(dec, '{'); err != nil {
		return Package{}, err
	}

	var pkg Package
	seen := make(map[string]struct{})
	for dec.More() {
		key, err := nextObjectKey(dec, seen)
		if err != nil {
			return Package{}, err
		}
		switch key {
		case "SPDXID":
			s, err := readString(dec, opts.MaxIdentityStringLen, "SPDXID")
			if err != nil {
				return Package{}, err
			}
			pkg.SPDXID = s
		case "name":
			s, err := readString(dec, opts.MaxIdentityStringLen, "name")
			if err != nil {
				return Package{}, err
			}
			pkg.Name = s
		case "versionInfo":
			s, err := readString(dec, opts.MaxIdentityStringLen, "versionInfo")
			if err != nil {
				return Package{}, err
			}
			pkg.VersionInfo = s
		case "licenseConcluded", "licenseDeclared":
			s, err := readString(dec, opts.MaxIdentityStringLen, key)
			if err != nil {
				return Package{}, err
			}
			if isUsefulLicense(s) {
				pkg.Licenses = appendUnique(pkg.Licenses, s)
			}
		case "externalRefs":
			refs, err := readExternalRefs(dec, opts, depth+1)
			if err != nil {
				return Package{}, err
			}
			pkg.ExternalRefs = refs
		default:
			if err := skipValue(dec, opts, depth+1); err != nil {
				return Package{}, err
			}
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return Package{}, err
	}
	return pkg, nil
}

func isUsefulLicense(s string) bool {
	if s == "" || s == "NOASSERTION" || s == "NONE" {
		return false
	}
	return true
}

func appendUnique(list []string, val string) []string {
	for _, existing := range list {
		if existing == val {
			return list
		}
	}
	return append(list, val)
}

func readExternalRefs(dec *json.Decoder, opts ParseOptions, depth int) ([]ExternalRef, error) {
	if depth > opts.MaxDepth {
		return nil, limitError("JSON nesting depth exceeds max %d", opts.MaxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, nil
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '[' {
		return nil, errors.New("SPDX 'externalRefs' must be an array")
	}

	var refs []ExternalRef
	for dec.More() {
		if depth+1 > opts.MaxDepth {
			return nil, limitError("JSON nesting depth exceeds max %d", opts.MaxDepth)
		}
		if err := expectDelim(dec, '{'); err != nil {
			return nil, err
		}
		var ref ExternalRef
		seen := make(map[string]struct{})
		for dec.More() {
			key, err := nextObjectKey(dec, seen)
			if err != nil {
				return nil, err
			}
			switch key {
			case "referenceCategory":
				s, err := readString(dec, opts.MaxIdentityStringLen, "referenceCategory")
				if err != nil {
					return nil, err
				}
				ref.ReferenceCategory = s
			case "referenceType":
				s, err := readString(dec, opts.MaxIdentityStringLen, "referenceType")
				if err != nil {
					return nil, err
				}
				ref.ReferenceType = s
			case "referenceLocator":
				s, err := readString(dec, opts.MaxIdentityStringLen, "referenceLocator")
				if err != nil {
					return nil, err
				}
				ref.ReferenceLocator = s
			default:
				if err := skipValue(dec, opts, depth+2); err != nil {
					return nil, err
				}
			}
		}
		if err := expectDelim(dec, '}'); err != nil {
			return nil, err
		}
		if ref.ReferenceType == "purl" && ref.ReferenceLocator != "" {
			refs = append(refs, ref)
		}
	}
	if err := expectDelim(dec, ']'); err != nil {
		return nil, err
	}
	return refs, nil
}

func readRelationships(dec *json.Decoder, opts ParseOptions, depth int) ([]Relationship, error) {
	if depth > opts.MaxDepth {
		return nil, limitError("JSON nesting depth exceeds max %d", opts.MaxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, nil
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '[' {
		return nil, errors.New("SPDX 'relationships' must be an array")
	}

	rels := make([]Relationship, 0)
	for dec.More() {
		if len(rels) >= opts.MaxRelationships {
			return nil, limitError("relationship count exceeds max %d", opts.MaxRelationships)
		}
		if depth+1 > opts.MaxDepth {
			return nil, limitError("JSON nesting depth exceeds max %d", opts.MaxDepth)
		}
		if err := expectDelim(dec, '{'); err != nil {
			return nil, err
		}
		var rel Relationship
		seen := make(map[string]struct{})
		for dec.More() {
			key, err := nextObjectKey(dec, seen)
			if err != nil {
				return nil, err
			}
			switch key {
			case "spdxElementId":
				s, err := readString(dec, opts.MaxIdentityStringLen, "spdxElementId")
				if err != nil {
					return nil, err
				}
				rel.SpdxElementID = s
			case "relatedSpdxElement":
				s, err := readString(dec, opts.MaxIdentityStringLen, "relatedSpdxElement")
				if err != nil {
					return nil, err
				}
				rel.RelatedSpdxElement = s
			case "relationshipType":
				s, err := readString(dec, opts.MaxIdentityStringLen, "relationshipType")
				if err != nil {
					return nil, err
				}
				rel.RelationshipType = s
			default:
				if err := skipValue(dec, opts, depth+2); err != nil {
					return nil, err
				}
			}
		}
		if err := expectDelim(dec, '}'); err != nil {
			return nil, err
		}
		rels = append(rels, rel)
	}
	if err := expectDelim(dec, ']'); err != nil {
		return nil, err
	}
	return rels, nil
}

func nextObjectKey(dec *json.Decoder, seen map[string]struct{}) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", err
	}
	key, ok := tok.(string)
	if !ok {
		return "", fmt.Errorf("expected JSON object key, got %T", tok)
	}
	if _, dup := seen[key]; dup {
		return "", fmt.Errorf("duplicate JSON key %q", key)
	}
	seen[key] = struct{}{}
	return key, nil
}

func readString(dec *json.Decoder, maxLen int, field string) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", err
	}
	s, ok := tok.(string)
	if !ok {
		return "", fmt.Errorf("field %q must be a string", field)
	}
	if len(s) > maxLen {
		return "", limitError("field %q length %d exceeds max %d", field, len(s), maxLen)
	}
	return s, nil
}

func expectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	got, ok := tok.(json.Delim)
	if !ok || got != want {
		return fmt.Errorf("expected JSON delimiter %q, got %v", want, tok)
	}
	return nil
}

// skipValue recursively validates nesting depth, duplicate keys, and metadata
// string length limits for unknown/unretained SPDX fields.
func skipValue(dec *json.Decoder, opts ParseOptions, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch v := tok.(type) {
	case string:
		if len(v) > opts.MaxMetadataStringLen {
			return limitError("metadata string length %d exceeds max %d", len(v), opts.MaxMetadataStringLen)
		}
		return nil
	case json.Delim:
		if depth > opts.MaxDepth {
			return limitError("JSON nesting depth exceeds max %d", opts.MaxDepth)
		}
		switch v {
		case '{':
			seen := make(map[string]struct{})
			for dec.More() {
				if _, err := nextObjectKey(dec, seen); err != nil {
					return err
				}
				if err := skipValue(dec, opts, depth+1); err != nil {
					return err
				}
			}
			return expectDelim(dec, '}')
		case '[':
			for dec.More() {
				if err := skipValue(dec, opts, depth+1); err != nil {
					return err
				}
			}
			return expectDelim(dec, ']')
		default:
			return fmt.Errorf("unexpected JSON delimiter %q", v)
		}
	default:
		return nil
	}
}
