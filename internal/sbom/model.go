/*
    Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

   http://www.apache.org/licenses/LICENSE-2.0
*/

package sbom

// SBOM holds the retained SPDX 2.3 JSON fields needed for graph analysis.
type SBOM struct {
	SPDXVersion   string         `json:"spdxVersion,omitempty"`
	Packages      []Package      `json:"packages"`
	Relationships []Relationship `json:"relationships"`
}

// Package represents an SPDX package entry.
type Package struct {
	SPDXID       string        `json:"SPDXID"`
	Name         string        `json:"name"`
	VersionInfo  string        `json:"versionInfo,omitempty"`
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

// ExternalRef represents an SPDX external reference. URLs are never fetched.
type ExternalRef struct {
	ReferenceCategory string `json:"referenceCategory,omitempty"`
	ReferenceType     string `json:"referenceType,omitempty"`
	ReferenceLocator  string `json:"referenceLocator,omitempty"`
}

// Relationship represents an SPDX relationship between two elements.
type Relationship struct {
	SpdxElementID      string `json:"spdxElementId"`
	RelatedSpdxElement string `json:"relatedSpdxElement"`
	RelationshipType   string `json:"relationshipType"`
}
