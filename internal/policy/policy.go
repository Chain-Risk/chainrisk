/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

// Package policy loads strict JSON policy files (.chainrisk.json) with
// CI thresholds and expiring package waivers.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const maxPolicyBytes = 1 << 20 // 1 MiB

// Waiver suppresses a known high-impact package key until Expires (optional).
type Waiver struct {
	Key     string `json:"key"`
	Reason  string `json:"reason"`
	Expires string `json:"expires,omitempty"` // YYYY-MM-DD or RFC3339
}

// Config represents a .chainrisk.json policy document.
type Config struct {
	Extends             string   `json:"extends,omitempty"` // strict, balanced, audit-only
	Scope               string   `json:"scope,omitempty"`
	IncludeContains     *bool    `json:"includeContains,omitempty"`
	FailOnImpact        *int     `json:"failOnImpact,omitempty"`
	FailOnNewHighImpact *int     `json:"failOnNewHighImpact,omitempty"`
	FailOnVulnImpact    *int     `json:"failOnVulnImpact,omitempty"`
	FailOnCycles        *bool    `json:"failOnCycles,omitempty"`
	FailOnDangling      *bool    `json:"failOnDangling,omitempty"`
	FailOnCopyleft      *bool    `json:"failOnCopyleft,omitempty"`
	MinPURLCoverage     *float64 `json:"minPurlCoverage,omitempty"`
	Ignore              []Waiver `json:"ignore,omitempty"`
}

func boolPtr(v bool) *bool        { return &v }
func intPtr(v int) *int           { return &v }
func floatPtr(v float64) *float64 { return &v }

func applyProfile(cfg *Config) error {
	switch strings.ToLower(strings.TrimSpace(cfg.Extends)) {
	case "":
		return nil
	case "strict":
		if cfg.Scope == "" {
			cfg.Scope = "runtime"
		}
		if cfg.FailOnImpact == nil {
			cfg.FailOnImpact = intPtr(15)
		}
		if cfg.FailOnNewHighImpact == nil {
			cfg.FailOnNewHighImpact = intPtr(5)
		}
		if cfg.FailOnVulnImpact == nil {
			cfg.FailOnVulnImpact = intPtr(1)
		}
		if cfg.FailOnCycles == nil {
			cfg.FailOnCycles = boolPtr(true)
		}
		if cfg.FailOnDangling == nil {
			cfg.FailOnDangling = boolPtr(true)
		}
		if cfg.FailOnCopyleft == nil {
			cfg.FailOnCopyleft = boolPtr(true)
		}
		if cfg.MinPURLCoverage == nil {
			cfg.MinPURLCoverage = floatPtr(95)
		}
	case "balanced":
		if cfg.Scope == "" {
			cfg.Scope = "runtime"
		}
		if cfg.FailOnImpact == nil {
			cfg.FailOnImpact = intPtr(50)
		}
		if cfg.FailOnNewHighImpact == nil {
			cfg.FailOnNewHighImpact = intPtr(10)
		}
		if cfg.FailOnVulnImpact == nil {
			cfg.FailOnVulnImpact = intPtr(1)
		}
		if cfg.MinPURLCoverage == nil {
			cfg.MinPURLCoverage = floatPtr(80)
		}
	case "audit-only":
		if cfg.Scope == "" {
			cfg.Scope = "all"
		}
	default:
		return fmt.Errorf("unknown policy profile %q (allowed: strict, balanced, audit-only)", cfg.Extends)
	}
	return nil
}

// LoadFile reads and strictly validates a JSON policy file.
func LoadFile(path string) (*Config, error) {
	f, err := os.Open(path) //nolint:gosec // G304: caller-supplied policy config path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("policy file %q is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPolicyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPolicyBytes {
		return nil, fmt.Errorf("policy file exceeds max %d bytes", maxPolicyBytes)
	}
	return ParseBytes(data)
}

// ParseBytes strictly decodes a JSON policy document rejecting unknown fields.
func ParseBytes(data []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("invalid policy JSON: %w", err)
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("invalid trailing policy JSON: %w", err)
		}
		return nil, fmt.Errorf("unexpected trailing policy JSON token: %v", tok)
	}
	if err := applyProfile(&cfg); err != nil {
		return nil, err
	}
	switch cfg.Scope {
	case "", "runtime", "dev", "build", "all":
	default:
		return nil, fmt.Errorf("invalid policy scope %q (allowed: runtime, dev, build, all)", cfg.Scope)
	}
	if cfg.MinPURLCoverage != nil && (*cfg.MinPURLCoverage < 0 || *cfg.MinPURLCoverage > 100) {
		return nil, errors.New("policy minPurlCoverage must be between 0 and 100")
	}
	for i, w := range cfg.Ignore {
		if strings.TrimSpace(w.Key) == "" {
			return nil, fmt.Errorf("policy ignore[%d]: key is required", i)
		}
		if w.Expires != "" {
			if _, err := parseExpiry(w.Expires); err != nil {
				return nil, fmt.Errorf("policy ignore[%d] (%q): %w", i, w.Key, err)
			}
		}
	}
	return &cfg, nil
}

// ActiveWaivers returns a map of currently active waived keys and warnings for
// any expired waivers.
func (c *Config) ActiveWaivers(now time.Time) (active map[string]Waiver, warnings []string) {
	active = make(map[string]Waiver)
	if c == nil {
		return active, nil
	}
	for _, w := range c.Ignore {
		if w.Expires != "" {
			exp, err := parseExpiry(w.Expires)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("invalid expiry for waiver %q: %v", w.Key, err))
				continue
			}
			if now.After(exp) {
				warnings = append(warnings, fmt.Sprintf("waiver for %q expired on %s and is no longer active", w.Key, w.Expires))
				continue
			}
		}
		active[w.Key] = w
	}
	return active, warnings
}

func parseExpiry(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.Add(24*time.Hour - time.Second), nil
	}
	return time.Time{}, fmt.Errorf("invalid expiry %q (expected YYYY-MM-DD or RFC3339)", s)
}
