/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package vuln

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

// Intel holds optional offline exploit-intelligence snapshots (EPSS scores and
// CISA KEV membership) keyed by uppercase CVE ID.
type Intel struct {
	EPSS map[string]float64 `json:"epss,omitempty"`
	KEV  map[string]bool    `json:"kev,omitempty"`
}

// Lookup returns the maximum EPSS score (0-1) and whether any finding ID appears
// in the offline KEV catalog.
func (in *Intel) Lookup(findings []Finding) (maxEPSS float64, inKEV bool) {
	if in == nil {
		return 0, false
	}
	for _, f := range findings {
		id := strings.ToUpper(strings.TrimSpace(f.ID))
		if id == "" {
			continue
		}
		if s, ok := in.EPSS[id]; ok && s > maxEPSS {
			maxEPSS = s
		}
		if in.KEV[id] {
			inKEV = true
		}
	}
	return maxEPSS, inKEV
}

// LoadEPSSFile loads a bounded offline FIRST EPSS CSV or JSON snapshot.
// Supported formats:
//   - CSV: header with cve,epss[,percentile] (ignores leading #comment lines)
//   - JSON: {"data":[{"cve":"CVE-...","epss":"0.91"}]} or {"CVE-...":0.91}
func LoadEPSSFile(path string, maxBytes int64) (map[string]float64, error) {
	data, err := readRegularBounded(path, maxBytes, "EPSS snapshot")
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("empty EPSS snapshot")
	}
	if trimmed[0] == '{' {
		return parseEPSSJSON(trimmed)
	}
	return parseEPSSCSV(trimmed)
}

func parseEPSSJSON(data []byte) (map[string]float64, error) {
	var wrapped struct {
		Data []struct {
			CVE  string `json:"cve"`
			EPSS any    `json:"epss"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &wrapped); err == nil && len(wrapped.Data) > 0 {
		out := make(map[string]float64, len(wrapped.Data))
		for _, row := range wrapped.Data {
			id := strings.ToUpper(strings.TrimSpace(row.CVE))
			if id == "" {
				continue
			}
			score, ok := parseFloatAny(row.EPSS)
			if ok && score >= 0 && score <= 1 {
				out[id] = score
			}
		}
		return out, nil
	}
	var flat map[string]float64
	if err := json.Unmarshal(data, &flat); err != nil {
		return nil, fmt.Errorf("invalid EPSS JSON: %w", err)
	}
	out := make(map[string]float64, len(flat))
	for k, v := range flat {
		if v >= 0 && v <= 1 {
			out[strings.ToUpper(strings.TrimSpace(k))] = v
		}
	}
	return out, nil
}

func parseEPSSCSV(data []byte) (map[string]float64, error) {
	lines := strings.Split(string(data), "\n")
	var filtered []string
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		filtered = append(filtered, t)
	}
	if len(filtered) == 0 {
		return nil, errors.New("EPSS CSV contains no data rows")
	}
	r := csv.NewReader(strings.NewReader(strings.Join(filtered, "\n")))
	records, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("invalid EPSS CSV: %w", err)
	}
	out := make(map[string]float64, len(records))
	start := 0
	if len(records) > 0 && len(records[0]) >= 2 && strings.EqualFold(strings.TrimSpace(records[0][0]), "cve") {
		start = 1
	}
	for _, rec := range records[start:] {
		if len(rec) < 2 {
			continue
		}
		id := strings.ToUpper(strings.TrimSpace(rec[0]))
		score, err := strconv.ParseFloat(strings.TrimSpace(rec[1]), 64)
		if err != nil || id == "" || score < 0 || score > 1 {
			continue
		}
		out[id] = score
	}
	return out, nil
}

// LoadKEVFile loads a bounded offline CISA Known Exploited Vulnerabilities JSON
// catalog (vulnerabilities[].cveID) or JSON array of CVE IDs.
func LoadKEVFile(path string, maxBytes int64) (map[string]bool, error) {
	data, err := readRegularBounded(path, maxBytes, "KEV catalog")
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("empty KEV catalog")
	}
	out := make(map[string]bool)
	if trimmed[0] == '[' {
		var list []string
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, fmt.Errorf("invalid KEV JSON array: %w", err)
		}
		for _, id := range list {
			if c := strings.ToUpper(strings.TrimSpace(id)); c != "" {
				out[c] = true
			}
		}
		return out, nil
	}
	var doc struct {
		Vulnerabilities []struct {
			CVEID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return nil, fmt.Errorf("invalid KEV JSON: %w", err)
	}
	for _, v := range doc.Vulnerabilities {
		if c := strings.ToUpper(strings.TrimSpace(v.CVEID)); c != "" {
			out[c] = true
		}
	}
	return out, nil
}

func readRegularBounded(path string, maxBytes int64, label string) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = sbom.DefaultMaxFileBytes
	}
	f, err := os.Open(path) //nolint:gosec // G304: caller-supplied offline snapshot path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s %q is not a regular file", label, path)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeds max %d bytes", sbom.ErrLimitExceeded, label, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeds max %d bytes", sbom.ErrLimitExceeded, label, maxBytes)
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("invalid UTF-8 in %s", label)
	}
	return data, nil
}

func parseFloatAny(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	default:
		return 0, false
	}
}
