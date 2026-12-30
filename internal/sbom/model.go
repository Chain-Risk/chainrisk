/*
    Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

   http://www.apache.org/licenses/LICENSE-2.0
*/

package sbom

import "fmt"

// InputFormat selects SBOM format detection mode.
type InputFormat string

const (
	InputFormatAuto      InputFormat = "auto"
	InputFormatSPDX      InputFormat = "spdx"
	InputFormatSPDX3     InputFormat = "spdx3"
	InputFormatCycloneDX InputFormat = "cyclonedx"
)

// ParseInputFormat validates an --input-format flag value.
func ParseInputFormat(s string) (InputFormat, error) {
	switch InputFormat(s) {
	case "", InputFormatAuto:
		return InputFormatAuto, nil
	case InputFormatSPDX:
		return InputFormatSPDX, nil
	case InputFormatSPDX3:
		return InputFormatSPDX3, nil
	case InputFormatCycloneDX:
		return InputFormatCycloneDX, nil
	default:
		return "", fmt.Errorf("invalid input-format %q (allowed: auto, spdx, spdx3, cyclonedx)", s)
	}
}

// Document is the format-agnostic SBOM intermediate representation consumed by
// internal/graph.
type Document struct {
	Format        InputFormat    `json:"format"`
	SpecVersion   string         `json:"specVersion,omitempty"`
	Packages      []Package      `json:"packages"`
	Relationships []Relationship `json:"relationships"`
	RootIDs       []string       `json:"rootIds,omitempty"`
	Warnings      []string       `json:"warnings,omitempty"`
}

// SBOM holds retained SPDX 2.3 JSON fields.
type SBOM struct {
	SPDXVersion   string         `json:"spdxVersion,omitempty"`
	Packages      []Package      `json:"packages"`
	Relationships []Relationship `json:"relationships"`
}

// ToDocument converts an SPDX SBOM into the unified Document IR.
func (s *SBOM) ToDocument() *Document {
	if s == nil {
		return nil
	}
	return &Document{
		Format:        InputFormatSPDX,
		SpecVersion:   s.SPDXVersion,
		Packages:      s.Packages,
		Relationships: s.Relationships,
	}
}

// Package represents a software component in SPDX 2.3, SPDX 3.0, or CycloneDX.
type Package struct {
	SPDXID       string        `json:"SPDXID"`
	Group        string        `json:"group,omitempty"`
	Name         string        `json:"name"`
	VersionInfo  string        `json:"versionInfo,omitempty"`
	Scope        string        `json:"scope,omitempty"`
	Licenses     []string      `json:"licenses,omitempty"`
	ExternalRefs []ExternalRef `json:"externalRefs,omitempty"`
}

// PURLs returns the non-empty reference locators with referenceType "purl".
func (p Package) PURLs() []string {
	var out []string
	for _, ref := range p.ExternalRefs {
		if ref.ReferenceType == "purl" && ref.ReferenceLocator != "" {
			out = append(out, ref.ReferenceLocator)
		}
	}
	return out
}

// ExternalRef represents a package external reference. URLs are never fetched.
type ExternalRef struct {
	ReferenceCategory string `json:"referenceCategory,omitempty"`
	ReferenceType     string `json:"referenceType,omitempty"`
	ReferenceLocator  string `json:"referenceLocator,omitempty"`
}

// Relationship represents a directed relationship between two package IDs.
type Relationship struct {
	SpdxElementID      string `json:"spdxElementId"`
	RelatedSpdxElement string `json:"relatedSpdxElement"`
	RelationshipType   string `json:"relationshipType"`
}
