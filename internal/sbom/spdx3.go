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
	"strings"
)

// parseSPDX3Bytes parses SPDX 3.0 JSON-LD (@context + @graph) into Document IR.
func parseSPDX3Bytes(data []byte, opts ParseOptions) (*Document, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := expectDelim(dec, '{'); err != nil {
		return nil, fmt.Errorf("invalid SPDX 3.0 JSON-LD root: %w", err)
	}

	doc := &Document{
		Format:        InputFormatSPDX3,
		SpecVersion:   "3.0",
		Packages:      make([]Package, 0),
		Relationships: make([]Relationship, 0),
	}

	hasGraph := false
	seen := make(map[string]struct{})
	for dec.More() {
		key, err := nextObjectKey(dec, seen)
		if err != nil {
			return nil, err
		}
		switch key {
		case "@context":
			if err := skipValue(dec, opts, 2); err != nil {
				return nil, err
			}
		case "@graph":
			hasGraph = true
			if err := readSPDX3Graph(dec, opts, doc); err != nil {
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
	if !hasGraph {
		return nil, errors.New("SPDX 3.0 JSON-LD must contain a '@graph' array")
	}
	return doc, nil
}

func readSPDX3Graph(dec *json.Decoder, opts ParseOptions, doc *Document) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return nil
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return errors.New("SPDX 3.0 '@graph' must be an array")
	}

	seenIDs := make(map[string]struct{})
	for dec.More() {
		if err := expectDelim(dec, '{'); err != nil {
			return err
		}
		var elemType, spdxID, name, version, purl string
		var from string
		var to []string
		var relType string
		var roots []string

		objSeen := make(map[string]struct{})
		for dec.More() {
			key, err := nextObjectKey(dec, objSeen)
			if err != nil {
				return err
			}
			switch key {
			case "type", "@type":
				s, err := readString(dec, opts.MaxIdentityStringLen, key)
				if err != nil {
					return err
				}
				elemType = s
			case "spdxId", "@id":
				s, err := readString(dec, opts.MaxIdentityStringLen, key)
				if err != nil {
					return err
				}
				spdxID = s
			case "name":
				s, err := readString(dec, opts.MaxIdentityStringLen, key)
				if err != nil {
					return err
				}
				name = s
			case "software_packageVersion", "packageVersion":
				s, err := readString(dec, opts.MaxIdentityStringLen, key)
				if err != nil {
					return err
				}
				version = s
			case "software_packageUrl", "packageUrl":
				s, err := readString(dec, opts.MaxIdentityStringLen, key)
				if err != nil {
					return err
				}
				purl = s
			case "externalIdentifier":
				if p, err := readSPDX3ExtIdentifiers(dec, opts); err != nil {
					return err
				} else if p != "" && purl == "" {
					purl = p
				}
			case "from":
				s, err := readString(dec, opts.MaxIdentityStringLen, key)
				if err != nil {
					return err
				}
				from = s
			case "to":
				list, err := readStringSlice(dec, opts, 3, key)
				if err != nil {
					return err
				}
				to = list
			case "relationshipType":
				s, err := readString(dec, opts.MaxIdentityStringLen, key)
				if err != nil {
					return err
				}
				relType = s
			case "rootElement":
				list, err := readStringSlice(dec, opts, 3, key)
				if err != nil {
					return err
				}
				roots = list
			default:
				if err := skipValue(dec, opts, 3); err != nil {
					return err
				}
			}
		}
		if err := expectDelim(dec, '}'); err != nil {
			return err
		}

		switch elemType {
		case "software_Package", "Package", "software_Sbom":
			if spdxID == "" {
				continue
			}
			if elemType == "software_Sbom" {
				doc.RootIDs = append(doc.RootIDs, roots...)
				continue
			}
			if len(doc.Packages) >= opts.MaxPackages {
				return limitError("package count exceeds max %d", opts.MaxPackages)
			}
			if _, dup := seenIDs[spdxID]; dup {
				return fmt.Errorf("duplicate SPDX 3.0 spdxId %q", spdxID)
			}
			seenIDs[spdxID] = struct{}{}
			pkg := Package{
				SPDXID:      spdxID,
				Name:        name,
				VersionInfo: version,
			}
			if purl != "" {
				pkg.ExternalRefs = []ExternalRef{{
					ReferenceCategory: "PACKAGE-MANAGER",
					ReferenceType:     "purl",
					ReferenceLocator:  purl,
				}}
			}
			doc.Packages = append(doc.Packages, pkg)
		case "SpdxDocument":
			doc.RootIDs = append(doc.RootIDs, roots...)
		case "Relationship":
			normType := normalizeSPDX3RelType(relType)
			for _, target := range to {
				if len(doc.Relationships) >= opts.MaxRelationships {
					return limitError("relationship count exceeds max %d", opts.MaxRelationships)
				}
				doc.Relationships = append(doc.Relationships, Relationship{
					SpdxElementID:      from,
					RelatedSpdxElement: target,
					RelationshipType:   normType,
				})
			}
		}
	}
	return expectDelim(dec, ']')
}

func readSPDX3ExtIdentifiers(dec *json.Decoder, opts ParseOptions) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", err
	}
	if tok == nil {
		return "", nil
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return "", errors.New("SPDX 3.0 'externalIdentifier' must be an array")
	}
	var purl string
	for dec.More() {
		if err := expectDelim(dec, '{'); err != nil {
			return "", err
		}
		var idType, identifier string
		seen := make(map[string]struct{})
		for dec.More() {
			key, err := nextObjectKey(dec, seen)
			if err != nil {
				return "", err
			}
			switch key {
			case "externalIdentifierType":
				s, err := readString(dec, opts.MaxIdentityStringLen, key)
				if err != nil {
					return "", err
				}
				idType = s
			case "identifier":
				s, err := readString(dec, opts.MaxIdentityStringLen, key)
				if err != nil {
					return "", err
				}
				identifier = s
			default:
				if err := skipValue(dec, opts, 4); err != nil {
					return "", err
				}
			}
		}
		if err := expectDelim(dec, '}'); err != nil {
			return "", err
		}
		if purl == "" && strings.EqualFold(idType, "packageUrl") && identifier != "" {
			purl = identifier
		}
	}
	return purl, expectDelim(dec, ']')
}

func normalizeSPDX3RelType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "dependson", "depends_on":
		return "DEPENDS_ON"
	case "dependencyof", "dependency_of":
		return "DEPENDENCY_OF"
	case "runtimedependencyof", "runtime_dependency_of":
		return "RUNTIME_DEPENDENCY_OF"
	case "devdependencyof", "dev_dependency_of":
		return "DEV_DEPENDENCY_OF"
	case "devtoolof", "dev_tool_of":
		return "DEV_TOOL_OF"
	case "builddependencyof", "build_dependency_of":
		return "BUILD_DEPENDENCY_OF"
	case "buildtoolof", "build_tool_of":
		return "BUILD_TOOL_OF"
	case "optionaldependencyof", "optional_dependency_of":
		return "OPTIONAL_DEPENDENCY_OF"
	case "contains":
		return "CONTAINS"
	case "staticlink", "static_link":
		return "STATIC_LINK"
	case "dynamiclink", "dynamic_link":
		return "DYNAMIC_LINK"
	default:
		return strings.ToUpper(strings.TrimSpace(raw))
	}
}
