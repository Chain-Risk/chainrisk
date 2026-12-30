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
)

type cdxParser struct {
	opts       ParseOptions
	doc        *Document
	seenBomRef map[string]struct{}
	compScope  map[string]string
	genSeq     int
	hasFormat  bool
	bomFormat  string
}

// parseCycloneDXBytes strictly parses CycloneDX 1.4/1.5/1.6/1.7 JSON into Document.
func parseCycloneDXBytes(data []byte, opts ParseOptions) (*Document, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := expectDelim(dec, '{'); err != nil {
		return nil, fmt.Errorf("invalid CycloneDX JSON root: %w", err)
	}

	p := &cdxParser{
		opts: opts,
		doc: &Document{
			Format:        InputFormatCycloneDX,
			Packages:      make([]Package, 0),
			Relationships: make([]Relationship, 0),
		},
		seenBomRef: make(map[string]struct{}),
		compScope:  make(map[string]string),
	}

	seen := make(map[string]struct{})
	for dec.More() {
		key, err := nextObjectKey(dec, seen)
		if err != nil {
			return nil, err
		}
		switch key {
		case "bomFormat":
			s, err := readString(dec, opts.MaxIdentityStringLen, "bomFormat")
			if err != nil {
				return nil, err
			}
			p.hasFormat = true
			p.bomFormat = s
		case "specVersion":
			s, err := readString(dec, opts.MaxIdentityStringLen, "specVersion")
			if err != nil {
				return nil, err
			}
			p.doc.SpecVersion = s
		case "metadata":
			if err := p.readMetadata(dec, 2); err != nil {
				return nil, err
			}
		case "components":
			if _, err := p.readComponents(dec, 2); err != nil {
				return nil, err
			}
		case "services":
			if err := p.readServices(dec, 2); err != nil {
				return nil, err
			}
		case "dependencies":
			if err := p.readDependencies(dec, 2); err != nil {
				return nil, err
			}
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
	if !p.hasFormat || p.bomFormat != "CycloneDX" {
		return nil, errors.New("CycloneDX SBOM must specify \"bomFormat\": \"CycloneDX\"")
	}
	switch p.doc.SpecVersion {
	case "1.4", "1.5", "1.6", "1.7":
		// Supported CycloneDX spec versions.
	case "":
		p.doc.Warnings = append(p.doc.Warnings, "CycloneDX specVersion is missing")
	default:
		p.doc.Warnings = append(p.doc.Warnings, fmt.Sprintf("CycloneDX specVersion %q is outside tested range (1.4-1.7)", p.doc.SpecVersion))
	}
	// Apply CycloneDX component scopes (optional/excluded) to emitted dependencies.
	for i := range p.doc.Relationships {
		rel := &p.doc.Relationships[i]
		if rel.RelationshipType != "DEPENDS_ON" {
			continue
		}
		switch p.compScope[rel.RelatedSpdxElement] {
		case "optional":
			rel.RelationshipType = "OPTIONAL_DEPENDENCY_OF"
		case "excluded":
			rel.RelationshipType = "EXCLUDED"
		}
	}
	return p.doc, nil
}

func (p *cdxParser) readMetadata(dec *json.Decoder, depth int) error {
	if depth > p.opts.MaxDepth {
		return limitError("JSON nesting depth exceeds max %d", p.opts.MaxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return nil
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return errors.New("CycloneDX 'metadata' must be an object")
	}

	seen := make(map[string]struct{})
	for dec.More() {
		key, err := nextObjectKey(dec, seen)
		if err != nil {
			return err
		}
		if key == "component" {
			id, ok, err := p.readComponentObject(dec, depth+1, true)
			if err != nil {
				return err
			}
			if ok {
				p.doc.RootIDs = append(p.doc.RootIDs, id)
			}
			continue
		}
		if err := skipValue(dec, p.opts, depth+1); err != nil {
			return err
		}
	}
	return expectDelim(dec, '}')
}

func (p *cdxParser) readComponents(dec *json.Decoder, depth int) ([]string, error) {
	if depth > p.opts.MaxDepth {
		return nil, limitError("JSON nesting depth exceeds max %d", p.opts.MaxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, nil
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, errors.New("CycloneDX 'components' must be an array")
	}
	var ids []string
	for dec.More() {
		id, ok, err := p.readComponentObject(dec, depth+1, false)
		if err != nil {
			return nil, err
		}
		if ok {
			ids = append(ids, id)
		}
	}
	return ids, expectDelim(dec, ']')
}

// readServices parses top-level CycloneDX services[] entries as nodes in the
// unified Document IR so service dependencies participate in graph analysis.
func (p *cdxParser) readServices(dec *json.Decoder, depth int) error {
	if depth > p.opts.MaxDepth {
		return limitError("JSON nesting depth exceeds max %d", p.opts.MaxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return nil
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return errors.New("CycloneDX 'services' must be an array")
	}
	for dec.More() {
		if err := expectDelim(dec, '{'); err != nil {
			return err
		}
		if len(p.doc.Packages) >= p.opts.MaxPackages {
			return limitError("package count exceeds max %d", p.opts.MaxPackages)
		}
		var bomRef, group, name, version string
		seen := make(map[string]struct{})
		for dec.More() {
			key, err := nextObjectKey(dec, seen)
			if err != nil {
				return err
			}
			switch key {
			case "bom-ref":
				s, err := readString(dec, p.opts.MaxIdentityStringLen, "bom-ref")
				if err != nil {
					return err
				}
				bomRef = s
			case "group":
				s, err := readString(dec, p.opts.MaxIdentityStringLen, "group")
				if err != nil {
					return err
				}
				group = s
			case "name":
				s, err := readString(dec, p.opts.MaxIdentityStringLen, "name")
				if err != nil {
					return err
				}
				name = s
			case "version":
				s, err := readString(dec, p.opts.MaxIdentityStringLen, "version")
				if err != nil {
					return err
				}
				version = s
			default:
				if err := skipValue(dec, p.opts, depth+2); err != nil {
					return err
				}
			}
		}
		if err := expectDelim(dec, '}'); err != nil {
			return err
		}
		if bomRef == "" {
			p.genSeq++
			bomRef = fmt.Sprintf("cdx-svc-%06d", p.genSeq)
			p.doc.Warnings = append(p.doc.Warnings,
				fmt.Sprintf("CycloneDX service %q missing bom-ref; assigned synthetic ID %s", name, bomRef))
		}
		if _, dup := p.seenBomRef[bomRef]; dup {
			return fmt.Errorf("duplicate CycloneDX bom-ref %q", bomRef)
		}
		p.seenBomRef[bomRef] = struct{}{}
		p.doc.Packages = append(p.doc.Packages, Package{
			SPDXID:      bomRef,
			Group:       group,
			Name:        name,
			VersionInfo: version,
		})
	}
	return expectDelim(dec, ']')
}

// readComponentObject parses one CycloneDX component (and recursively its nested
// components[] array). It returns the component's effective ID and whether a
// component object was parsed (false when JSON null).
func (p *cdxParser) readComponentObject(dec *json.Decoder, depth int, isRoot bool) (string, bool, error) {
	if depth > p.opts.MaxDepth {
		return "", false, limitError("JSON nesting depth exceeds max %d", p.opts.MaxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return "", false, err
	}
	if tok == nil {
		return "", false, nil
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return "", false, errors.New("CycloneDX component must be an object")
	}

	if len(p.doc.Packages) >= p.opts.MaxPackages {
		return "", false, limitError("package count exceeds max %d", p.opts.MaxPackages)
	}

	var bomRef, group, name, version, purl, scope string
	var nestedIDs []string
	var licenses []string
	// Reserve slot so parent appears before nested children deterministically.
	idx := len(p.doc.Packages)
	p.doc.Packages = append(p.doc.Packages, Package{})

	seen := make(map[string]struct{})
	for dec.More() {
		key, err := nextObjectKey(dec, seen)
		if err != nil {
			return "", false, err
		}
		switch key {
		case "bom-ref":
			s, err := readString(dec, p.opts.MaxIdentityStringLen, "bom-ref")
			if err != nil {
				return "", false, err
			}
			bomRef = s
		case "group":
			s, err := readString(dec, p.opts.MaxIdentityStringLen, "group")
			if err != nil {
				return "", false, err
			}
			group = s
		case "name":
			s, err := readString(dec, p.opts.MaxIdentityStringLen, "name")
			if err != nil {
				return "", false, err
			}
			name = s
		case "version":
			s, err := readString(dec, p.opts.MaxIdentityStringLen, "version")
			if err != nil {
				return "", false, err
			}
			version = s
		case "purl":
			s, err := readString(dec, p.opts.MaxIdentityStringLen, "purl")
			if err != nil {
				return "", false, err
			}
			purl = s
		case "scope":
			s, err := readString(dec, p.opts.MaxIdentityStringLen, "scope")
			if err != nil {
				return "", false, err
			}
			scope = s
		case "licenses":
			lics, err := p.readCDXLicenses(dec, depth+1)
			if err != nil {
				return "", false, err
			}
			for _, l := range lics {
				licenses = appendUnique(licenses, l)
			}
		case "components":
			children, err := p.readComponents(dec, depth+1)
			if err != nil {
				return "", false, err
			}
			nestedIDs = append(nestedIDs, children...)
		default:
			if err := skipValue(dec, p.opts, depth+1); err != nil {
				return "", false, err
			}
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return "", false, err
	}

	if bomRef == "" {
		p.genSeq++
		bomRef = fmt.Sprintf("cdx-gen-%06d", p.genSeq)
		kind := "component"
		if isRoot {
			kind = "metadata.component"
		}
		p.doc.Warnings = append(p.doc.Warnings,
			fmt.Sprintf("CycloneDX %s %q missing bom-ref; assigned synthetic ID %s", kind, name, bomRef))
	}
	if _, dup := p.seenBomRef[bomRef]; dup {
		return "", false, fmt.Errorf("duplicate CycloneDX bom-ref %q", bomRef)
	}
	p.seenBomRef[bomRef] = struct{}{}
	if scope != "" {
		p.compScope[bomRef] = scope
	}

	for _, childID := range nestedIDs {
		if len(p.doc.Relationships) >= p.opts.MaxRelationships {
			return "", false, limitError("relationship count exceeds max %d", p.opts.MaxRelationships)
		}
		p.doc.Relationships = append(p.doc.Relationships, Relationship{
			SpdxElementID:      bomRef,
			RelatedSpdxElement: childID,
			RelationshipType:   "CONTAINS",
		})
	}

	pkg := Package{
		SPDXID:      bomRef,
		Group:       group,
		Name:        name,
		VersionInfo: version,
		Scope:       scope,
		Licenses:    licenses,
	}
	if purl != "" {
		pkg.ExternalRefs = []ExternalRef{{
			ReferenceCategory: "PACKAGE-MANAGER",
			ReferenceType:     "purl",
			ReferenceLocator:  purl,
		}}
	}
	p.doc.Packages[idx] = pkg
	return bomRef, true, nil
}

func (p *cdxParser) readCDXLicenses(dec *json.Decoder, depth int) ([]string, error) {
	if depth > p.opts.MaxDepth {
		return nil, limitError("JSON nesting depth exceeds max %d", p.opts.MaxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, nil
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, errors.New("CycloneDX licenses must be an array")
	}
	var out []string
	for dec.More() {
		if err := expectDelim(dec, '{'); err != nil {
			return nil, err
		}
		seen := make(map[string]struct{})
		for dec.More() {
			key, err := nextObjectKey(dec, seen)
			if err != nil {
				return nil, err
			}
			switch key {
			case "expression":
				s, err := readString(dec, p.opts.MaxIdentityStringLen, "expression")
				if err != nil {
					return nil, err
				}
				if isUsefulLicense(s) {
					out = appendUnique(out, s)
				}
			case "license":
				licTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				if licTok == nil {
					continue
				}
				if d, ok := licTok.(json.Delim); !ok || d != '{' {
					return nil, errors.New("CycloneDX license must be an object")
				}
				var id, name string
				lseen := make(map[string]struct{})
				for dec.More() {
					lkey, err := nextObjectKey(dec, lseen)
					if err != nil {
						return nil, err
					}
					switch lkey {
					case "id":
						id, err = readString(dec, p.opts.MaxIdentityStringLen, "id")
						if err != nil {
							return nil, err
						}
					case "name":
						name, err = readString(dec, p.opts.MaxIdentityStringLen, "name")
						if err != nil {
							return nil, err
						}
					default:
						if err := skipValue(dec, p.opts, depth+2); err != nil {
							return nil, err
						}
					}
				}
				if err := expectDelim(dec, '}'); err != nil {
					return nil, err
				}
				if isUsefulLicense(id) {
					out = appendUnique(out, id)
				} else if isUsefulLicense(name) {
					out = appendUnique(out, name)
				}
			default:
				if err := skipValue(dec, p.opts, depth+1); err != nil {
					return nil, err
				}
			}
		}
		if err := expectDelim(dec, '}'); err != nil {
			return nil, err
		}
	}
	return out, expectDelim(dec, ']')
}

func (p *cdxParser) readDependencies(dec *json.Decoder, depth int) error {
	if depth > p.opts.MaxDepth {
		return limitError("JSON nesting depth exceeds max %d", p.opts.MaxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return nil
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return errors.New("CycloneDX 'dependencies' must be an array")
	}

	for dec.More() {
		if depth+1 > p.opts.MaxDepth {
			return limitError("JSON nesting depth exceeds max %d", p.opts.MaxDepth)
		}
		if err := expectDelim(dec, '{'); err != nil {
			return err
		}
		var ref string
		var deps []string
		seen := make(map[string]struct{})
		for dec.More() {
			key, err := nextObjectKey(dec, seen)
			if err != nil {
				return err
			}
			switch key {
			case "ref":
				s, err := readString(dec, p.opts.MaxIdentityStringLen, "ref")
				if err != nil {
					return err
				}
				ref = s
			case "dependsOn":
				list, err := readStringSlice(dec, p.opts, depth+2, "dependsOn")
				if err != nil {
					return err
				}
				deps = list
			default:
				if err := skipValue(dec, p.opts, depth+2); err != nil {
					return err
				}
			}
		}
		if err := expectDelim(dec, '}'); err != nil {
			return err
		}
		for _, dep := range deps {
			if len(p.doc.Relationships) >= p.opts.MaxRelationships {
				return limitError("relationship count exceeds max %d", p.opts.MaxRelationships)
			}
			p.doc.Relationships = append(p.doc.Relationships, Relationship{
				SpdxElementID:      ref,
				RelatedSpdxElement: dep,
				RelationshipType:   "DEPENDS_ON",
			})
		}
	}
	return expectDelim(dec, ']')
}

func readStringSlice(dec *json.Decoder, opts ParseOptions, depth int, field string) ([]string, error) {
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
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, fmt.Errorf("field %q must be an array", field)
	}
	var out []string
	for dec.More() {
		if len(out) >= opts.MaxRelationships {
			return nil, limitError("field %q exceeds max %d items", field, opts.MaxRelationships)
		}
		s, err := readString(dec, opts.MaxIdentityStringLen, field)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	if err := expectDelim(dec, ']'); err != nil {
		return nil, err
	}
	return out, nil
}
