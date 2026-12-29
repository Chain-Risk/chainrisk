/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

// Package vuln parses offline vulnerability and VEX JSON reports (Trivy, Grype,
// OSV-Scanner, and OpenVEX) and correlates them with a chainrisk dependency graph.
package vuln

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

// Finding describes a normalized vulnerability finding matched from an offline report.
type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity,omitempty"`
	Package  string `json:"package,omitempty"`
	Version  string `json:"version,omitempty"`
	PURL     string `json:"purl,omitempty"`
	Status   string `json:"status,omitempty"` // affected, not_affected, fixed, under_investigation
	Source   string `json:"source"`           // trivy, grype, osv, openvex
}

// PackageSummary summarizes active vulnerability findings matched to a graph node.
type PackageSummary struct {
	MaxSeverity string    `json:"maxSeverity,omitempty"`
	Count       int       `json:"count"`
	Findings    []Finding `json:"findings"`
}

// Report holds parsed offline vulnerability findings and graph correlation results.
type Report struct {
	Source                string                    `json:"source"`
	TotalFindings         int                       `json:"totalFindings"`
	SuppressedByVEX       int                       `json:"suppressedByVex,omitempty"`
	SuppressedByPackageID map[string]bool           `json:"suppressedByPackageId,omitempty"`
	ByPackageID           map[string]PackageSummary `json:"byPackageId"`
	Warnings              []string                  `json:"warnings,omitempty"`
}

// LoadFile reads a bounded offline vulnerability/VEX JSON file and parses it.
func LoadFile(path string, maxBytes int64) (*Report, []Finding, error) {
	if maxBytes <= 0 {
		maxBytes = sbom.DefaultMaxFileBytes
	}
	f, err := os.Open(path) //nolint:gosec // G304: caller-supplied vulnerability report path
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("vulnerability report %q is not a regular file", path)
	}
	if info.Size() > maxBytes {
		return nil, nil, fmt.Errorf("%w: vulnerability report exceeds max %d bytes", sbom.ErrLimitExceeded, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, nil, fmt.Errorf("%w: vulnerability report exceeds max %d bytes", sbom.ErrLimitExceeded, maxBytes)
	}
	return ParseBytes(data)
}

// ParseBytes auto-detects and parses Trivy, Grype, OSV-Scanner, or OpenVEX JSON.
func ParseBytes(data []byte) (*Report, []Finding, error) {
	if !utf8.Valid(data) {
		return nil, nil, errors.New("invalid UTF-8 in vulnerability report")
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil, errors.New("empty vulnerability report")
	}

	var probe struct {
		Results []struct {
			Vulnerabilities []json.RawMessage `json:"Vulnerabilities"`
			Packages        []json.RawMessage `json:"packages"`
		} `json:"Results"`
		OSVResults []struct {
			Packages []json.RawMessage `json:"packages"`
		} `json:"results"`
		Matches    []json.RawMessage `json:"matches"`
		Statements []json.RawMessage `json:"statements"`
		Context    json.RawMessage   `json:"@context"`
	}
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return nil, nil, fmt.Errorf("invalid vulnerability JSON: %w", err)
	}

	var source string
	var findings []Finding
	var err error
	switch {
	case len(probe.Statements) > 0 || strings.Contains(string(probe.Context), "openvex"):
		source = "openvex"
		findings, err = parseOpenVEX(trimmed)
	case len(probe.Matches) > 0:
		source = "grype"
		findings, err = parseGrype(trimmed)
	case len(probe.Results) > 0:
		source = "trivy"
		findings, err = parseTrivy(trimmed)
	case len(probe.OSVResults) > 0:
		source = "osv"
		findings, err = parseOSV(trimmed)
	default:
		return nil, nil, errors.New("unrecognized vulnerability report format (supported: trivy, grype, osv, openvex)")
	}
	if err != nil {
		return nil, nil, err
	}
	return &Report{
		Source:        source,
		TotalFindings: len(findings),
		ByPackageID:   make(map[string]PackageSummary),
	}, findings, nil
}

// Correlate matches parsed findings against graph packages, suppressing any
// finding marked not_affected or fixed in OpenVEX.
func Correlate(rep *Report, findings []Finding, g *graph.Graph) {
	if rep == nil || g == nil {
		return
	}
	if rep.ByPackageID == nil {
		rep.ByPackageID = make(map[string]PackageSummary)
	}

	suppressedExactPURL := make(map[string]struct{})
	suppressedBasePURL := make(map[string]struct{})
	suppressedPkg := make(map[string]struct{})
	for _, f := range findings {
		if f.Status != "not_affected" && f.Status != "fixed" {
			continue
		}
		if f.PURL != "" {
			if hasPURLVersion(f.PURL) {
				suppressedExactPURL[f.ID+"|"+stripPURLQualifiers(f.PURL)] = struct{}{}
			} else {
				suppressedBasePURL[f.ID+"|"+graph.StripPURLVersion(f.PURL)] = struct{}{}
			}
		}
		if pkg := strings.ToLower(strings.TrimSpace(f.Package)); pkg != "" {
			suppressedPkg[f.ID+"|"+pkg+"@"+f.Version] = struct{}{}
		}
	}

	// Build fast lookup indices from graph.
	byNameVer := make(map[string][]string)
	byBasePURL := make(map[string][]string)
	for id, pkg := range g.Packages {
		nv := strings.ToLower(pkg.Name) + "@" + pkg.VersionInfo
		byNameVer[nv] = append(byNameVer[nv], id)
		if pkg.Group != "" {
			gnv := strings.ToLower(pkg.Group+"/"+pkg.Name) + "@" + pkg.VersionInfo
			byNameVer[gnv] = append(byNameVer[gnv], id)
		}
		for _, p := range pkg.PURLs() {
			base := graph.StripPURLVersion(p)
			byBasePURL[base] = append(byBasePURL[base], id)
		}
	}

	markSuppressed := func(f Finding) {
		var ids []string
		if f.PURL != "" {
			if m, ok := g.PURLIndex[f.PURL]; ok {
				ids = append(ids, m...)
			} else if m, ok := byBasePURL[graph.StripPURLVersion(f.PURL)]; ok && !hasPURLVersion(f.PURL) {
				ids = append(ids, m...)
			}
		}
		if len(ids) == 0 && f.Package != "" {
			if f.Version != "" {
				ids = append(ids, byNameVer[strings.ToLower(f.Package)+"@"+f.Version]...)
			} else if m, ok := g.NameIndex[f.Package]; ok {
				ids = append(ids, m...)
			}
		}
		if len(ids) == 0 {
			return
		}
		if rep.SuppressedByPackageID == nil {
			rep.SuppressedByPackageID = make(map[string]bool)
		}
		for _, id := range ids {
			rep.SuppressedByPackageID[id] = true
		}
	}

	matched := make(map[string][]Finding)
	seenMatch := make(map[string]struct{})
	for _, f := range findings {
		if f.Status == "not_affected" || f.Status == "fixed" {
			rep.SuppressedByVEX++
			markSuppressed(f)
			continue
		}
		if f.PURL != "" {
			if _, sup := suppressedExactPURL[f.ID+"|"+stripPURLQualifiers(f.PURL)]; sup {
				rep.SuppressedByVEX++
				markSuppressed(f)
				continue
			}
			if _, sup := suppressedBasePURL[f.ID+"|"+graph.StripPURLVersion(f.PURL)]; sup {
				rep.SuppressedByVEX++
				markSuppressed(f)
				continue
			}
		}
		if pkg := strings.ToLower(strings.TrimSpace(f.Package)); pkg != "" {
			if _, sup := suppressedPkg[f.ID+"|"+pkg+"@"+f.Version]; sup {
				rep.SuppressedByVEX++
				markSuppressed(f)
				continue
			}
		}

		var targets []string
		if f.PURL != "" {
			if ids, ok := g.PURLIndex[f.PURL]; ok {
				targets = append(targets, ids...)
			} else if ids, ok := byBasePURL[graph.StripPURLVersion(f.PURL)]; ok && f.Version == "" {
				targets = append(targets, ids...)
			}
		}
		if len(targets) == 0 && f.Package != "" {
			if f.Version != "" {
				targets = append(targets, byNameVer[strings.ToLower(f.Package)+"@"+f.Version]...)
			} else if ids, ok := g.NameIndex[f.Package]; ok {
				targets = append(targets, ids...)
			}
		}
		for _, id := range targets {
			key := id + "|" + f.ID
			if _, dup := seenMatch[key]; dup {
				continue
			}
			seenMatch[key] = struct{}{}
			matched[id] = append(matched[id], f)
		}
	}

	for id, list := range matched {
		sort.Slice(list, func(i, j int) bool {
			ri, rj := severityRank(list[i].Severity), severityRank(list[j].Severity)
			if ri != rj {
				return ri > rj
			}
			return list[i].ID < list[j].ID
		})
		rep.ByPackageID[id] = PackageSummary{
			MaxSeverity: list[0].Severity,
			Count:       len(list),
			Findings:    list,
		}
	}
}

func severityRank(s string) int {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM", "MODERATE":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

func stripPURLQualifiers(purl string) string {
	s := purl
	if i := strings.IndexByte(s, '#'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '?'); i >= 0 {
		s = s[:i]
	}
	return s
}

func hasPURLVersion(purl string) bool {
	s := stripPURLQualifiers(purl)
	at := strings.LastIndexByte(s, '@')
	if at <= 0 {
		return false
	}
	return at > strings.LastIndexByte(s, '/')
}

func parseTrivy(data []byte) ([]Finding, error) {
	var doc struct {
		Results []struct {
			Vulnerabilities []struct {
				VulnerabilityID  string `json:"VulnerabilityID"`
				PkgName          string `json:"PkgName"`
				InstalledVersion string `json:"InstalledVersion"`
				Severity         string `json:"Severity"`
				PkgIdentifier    struct {
					PURL string `json:"PURL"`
				} `json:"PkgIdentifier"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []Finding
	for _, r := range doc.Results {
		for _, v := range r.Vulnerabilities {
			out = append(out, Finding{
				ID:       v.VulnerabilityID,
				Severity: strings.ToUpper(v.Severity),
				Package:  v.PkgName,
				Version:  v.InstalledVersion,
				PURL:     v.PkgIdentifier.PURL,
				Status:   "affected",
				Source:   "trivy",
			})
		}
	}
	return out, nil
}

func parseGrype(data []byte) ([]Finding, error) {
	var doc struct {
		Matches []struct {
			Vulnerability struct {
				ID       string `json:"id"`
				Severity string `json:"severity"`
			} `json:"vulnerability"`
			Artifact struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				PURL    string `json:"purl"`
			} `json:"artifact"`
		} `json:"matches"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	out := make([]Finding, 0, len(doc.Matches))
	for _, m := range doc.Matches {
		out = append(out, Finding{
			ID:       m.Vulnerability.ID,
			Severity: strings.ToUpper(m.Vulnerability.Severity),
			Package:  m.Artifact.Name,
			Version:  m.Artifact.Version,
			PURL:     m.Artifact.PURL,
			Status:   "affected",
			Source:   "grype",
		})
	}
	return out, nil
}

func parseOSV(data []byte) ([]Finding, error) {
	var doc struct {
		Results []struct {
			Packages []struct {
				Package struct {
					Name    string `json:"name"`
					Version string `json:"version"`
					PURL    string `json:"purl"`
				} `json:"package"`
				Vulnerabilities []struct {
					ID               string `json:"id"`
					DatabaseSpecific struct {
						Severity string `json:"severity"`
					} `json:"database_specific"`
				} `json:"vulnerabilities"`
			} `json:"packages"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []Finding
	for _, r := range doc.Results {
		for _, p := range r.Packages {
			for _, v := range p.Vulnerabilities {
				out = append(out, Finding{
					ID:       v.ID,
					Severity: strings.ToUpper(v.DatabaseSpecific.Severity),
					Package:  p.Package.Name,
					Version:  p.Package.Version,
					PURL:     p.Package.PURL,
					Status:   "affected",
					Source:   "osv",
				})
			}
		}
	}
	return out, nil
}

func parseOpenVEX(data []byte) ([]Finding, error) {
	var doc struct {
		Statements []struct {
			Vulnerability struct {
				Name string `json:"name"`
				ID   string `json:"@id"`
			} `json:"vulnerability"`
			Products []struct {
				ID          string `json:"@id"`
				Identifiers struct {
					PURL string `json:"purl"`
				} `json:"identifiers"`
			} `json:"products"`
			Status string `json:"status"`
		} `json:"statements"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []Finding
	for _, s := range doc.Statements {
		vid := s.Vulnerability.Name
		if vid == "" {
			vid = s.Vulnerability.ID
		}
		for _, p := range s.Products {
			purl := p.Identifiers.PURL
			if purl == "" && strings.HasPrefix(p.ID, "pkg:") {
				purl = p.ID
			}
			out = append(out, Finding{
				ID:     vid,
				PURL:   purl,
				Status: strings.ToLower(strings.TrimSpace(s.Status)),
				Source: "openvex",
			})
		}
	}
	return out, nil
}
