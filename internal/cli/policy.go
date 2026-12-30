/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package cli

import (
	"bytes"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/Chain-Risk/chainrisk/internal/format"
	"github.com/Chain-Risk/chainrisk/internal/policy"
	"github.com/Chain-Risk/chainrisk/internal/sanitize"
)

type policyReport struct {
	Valid          bool            `json:"valid"`
	File           string          `json:"file"`
	Scope          string          `json:"scope"`
	ScopeSource    string          `json:"scopeSource"`
	IncludeContain bool            `json:"includeContains"`
	Thresholds     map[string]any  `json:"thresholds"`
	ActiveWaivers  []policy.Waiver `json:"activeWaivers"`
	ExpiredWaivers []policy.Waiver `json:"expiredWaivers"`
	Warnings       []string        `json:"warnings,omitempty"`
	PolicyFailed   bool            `json:"policyFailed"`
}

type policyJSON struct {
	SchemaVersion string       `json:"schemaVersion"`
	Command       string       `json:"command"`
	Report        policyReport `json:"report"`
}

// RunPolicy validates (.chainrisk.json) policy config and prints either a
// concise check verdict ("check") or a full explanation of effective thresholds
// and active/expired waivers ("explain").
func RunPolicy(mode string, path string, stdout, stderr io.Writer, opts Options, failOnExpired bool, now time.Time) error {
	fmtType, err := opts.formatType()
	if err != nil {
		return wrapSanitizedErr(err)
	}
	cfg, err := policy.LoadFile(path)
	if err != nil {
		return wrapSanitizedErr(fmt.Errorf("failed to load policy %s: %w", path, err))
	}
	if now.IsZero() {
		now = time.Now()
	}
	activeMap, warnings := cfg.ActiveWaivers(now)
	writeWarnings(stderr, warnings, opts.Quiet)

	activeList := make([]policy.Waiver, 0, len(activeMap))
	expiredList := make([]policy.Waiver, 0)
	for _, w := range cfg.Ignore {
		if _, ok := activeMap[w.Key]; ok {
			activeList = append(activeList, w)
		} else {
			expiredList = append(expiredList, w)
		}
	}
	sort.Slice(activeList, func(i, j int) bool { return activeList[i].Key < activeList[j].Key })
	sort.Slice(expiredList, func(i, j int) bool { return expiredList[i].Key < expiredList[j].Key })

	scope := cfg.Scope
	scopeSource := "policy"
	if scope == "" {
		scope = "runtime"
		scopeSource = "default"
	}
	includeContains := false
	if cfg.IncludeContains != nil {
		includeContains = *cfg.IncludeContains
	}
	thresholds := make(map[string]any)
	if cfg.FailOnImpact != nil {
		thresholds["failOnImpact"] = *cfg.FailOnImpact
	}
	if cfg.FailOnNewHighImpact != nil {
		thresholds["failOnNewHighImpact"] = *cfg.FailOnNewHighImpact
	}
	if cfg.FailOnVulnImpact != nil {
		thresholds["failOnVulnImpact"] = *cfg.FailOnVulnImpact
	}
	if cfg.FailOnCycles != nil {
		thresholds["failOnCycles"] = *cfg.FailOnCycles
	}
	if cfg.FailOnDangling != nil {
		thresholds["failOnDangling"] = *cfg.FailOnDangling
	}
	if cfg.FailOnCopyleft != nil {
		thresholds["failOnCopyleft"] = *cfg.FailOnCopyleft
	}
	if cfg.MinPURLCoverage != nil {
		thresholds["minPurlCoverage"] = *cfg.MinPURLCoverage
	}
	if cfg.Extends != "" {
		thresholds["extends"] = cfg.Extends
	}

	policyFailed := failOnExpired && len(expiredList) > 0
	rep := policyReport{
		Valid:          true,
		File:           path,
		Scope:          scope,
		ScopeSource:    scopeSource,
		IncludeContain: includeContains,
		Thresholds:     thresholds,
		ActiveWaivers:  activeList,
		ExpiredWaivers: expiredList,
		Warnings:       warnings,
		PolicyFailed:   policyFailed,
	}

	var out []byte
	if fmtType == format.FormatJSON {
		out, err = format.MarshalJSON(policyJSON{
			SchemaVersion: format.SchemaVersion,
			Command:       "policy " + mode,
			Report:        rep,
		})
		if err != nil {
			return wrapSanitizedErr(err)
		}
	} else {
		out = renderPolicyText(mode, rep, newPalette(opts.NoColor))
	}

	if err := writeOutput(stdout, out, opts); err != nil {
		return err
	}
	if policyFailed {
		return wrapSanitizedErr(fmt.Errorf("%w: %d expired waiver(s) found in policy %s", ErrPolicyFailed, len(expiredList), path))
	}
	return nil
}

func renderPolicyText(mode string, rep policyReport, p palette) []byte {
	var buf bytes.Buffer
	if mode == "check" {
		status := p.green("✔ VALID")
		if rep.PolicyFailed {
			status = p.red("✖ EXPIRED WAIVERS")
		}
		_, _ = fmt.Fprintf(&buf, "%s  %s (active waivers: %d, expired: %d, thresholds: %d)\n",
			status, sanitize.Terminal(rep.File), len(rep.ActiveWaivers), len(rep.ExpiredWaivers), len(rep.Thresholds))
		return buf.Bytes()
	}

	_, _ = fmt.Fprintf(&buf, "\n%s %s\n", p.cyan("▸"), p.bold("CHAINRISK POLICY EXPLAIN"))
	_, _ = fmt.Fprintf(&buf, "  File:             %s\n", sanitize.Terminal(rep.File))
	_, _ = fmt.Fprintf(&buf, "  Effective Scope:  %s %s\n", sanitize.Terminal(rep.Scope), p.dim("("+rep.ScopeSource+")"))
	_, _ = fmt.Fprintf(&buf, "  Include CONTAINS: %v\n", rep.IncludeContain)

	_, _ = fmt.Fprintf(&buf, "\n%s %s\n", p.cyan("▸"), p.bold("THRESHOLDS"))
	if len(rep.Thresholds) == 0 {
		_, _ = fmt.Fprintf(&buf, "  %s\n", p.dim("(none configured — CLI flags apply)"))
	} else {
		keys := make([]string, 0, len(rep.Thresholds))
		for k := range rep.Thresholds {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			_, _ = fmt.Fprintf(&buf, "  • %-22s %v\n", sanitize.Terminal(k), rep.Thresholds[k])
		}
	}

	_, _ = fmt.Fprintf(&buf, "\n%s %s (%d)\n", p.cyan("▸"), p.bold("ACTIVE WAIVERS"), len(rep.ActiveWaivers))
	if len(rep.ActiveWaivers) == 0 {
		_, _ = fmt.Fprintf(&buf, "  %s\n", p.dim("(none)"))
	}
	for _, w := range rep.ActiveWaivers {
		exp := w.Expires
		if exp == "" {
			exp = "no expiry"
		}
		_, _ = fmt.Fprintf(&buf, "  %s %s %s\n", p.green("✔"), sanitize.Terminal(w.Key), p.dim("("+sanitize.Terminal(exp)+")"))
		if w.Reason != "" {
			_, _ = fmt.Fprintf(&buf, "      reason: %s\n", sanitize.Terminal(w.Reason))
		}
	}

	if len(rep.ExpiredWaivers) > 0 {
		_, _ = fmt.Fprintf(&buf, "\n%s %s (%d)\n", p.yellow("▲"), p.bold("EXPIRED WAIVERS"), len(rep.ExpiredWaivers))
		for _, w := range rep.ExpiredWaivers {
			_, _ = fmt.Fprintf(&buf, "  %s %s %s\n", p.red("✖"), sanitize.Terminal(w.Key), p.dim("(expired "+sanitize.Terminal(w.Expires)+")"))
			if w.Reason != "" {
				_, _ = fmt.Fprintf(&buf, "      reason: %s\n", sanitize.Terminal(w.Reason))
			}
		}
	}
	_, _ = fmt.Fprintln(&buf)
	return buf.Bytes()
}
