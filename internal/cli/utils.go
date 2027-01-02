/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/
package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"github.com/Chain-Risk/chainrisk/internal/format"
	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/policy"
	"github.com/Chain-Risk/chainrisk/internal/safeout"
	"github.com/Chain-Risk/chainrisk/internal/sanitize"
	"github.com/Chain-Risk/chainrisk/internal/sbom"
	"github.com/Chain-Risk/chainrisk/internal/vuln"
)

// ErrPolicyFailed is returned (wrapped) when a policy threshold fails (exit 3).
var ErrPolicyFailed = errors.New("policy check failed")

// Options controls CLI input, graph, policy, and output behavior.
type Options struct {
	NoColor                bool
	RootDir                string
	NoFollow               bool
	MaxFileBytes           int64
	Scope                  string
	HasScope               bool
	IncludeContains        bool
	MaxNodes               int
	MaxEdges               int
	MaxDepth               int
	Timeout                time.Duration
	FailOnImpact           int
	HasFailOnImpact        bool
	Format                 string
	ShowPaths              bool
	Quiet                  bool
	Output                 string
	MaxDiagramNodes        int
	ToolVersion            string
	Top                    int
	FailOnNewHighImpact    int
	HasFailOnNewHighImpact bool
	FailOnVulnImpact       int
	HasFailOnVulnImpact    bool
	FailOnCycles           bool
	FailOnDangling         bool
	MinPURLCoverage        float64
	HasMinPURLCoverage     bool
	InputFormat            string
	PolicyPath             string
	VulnReportPath         string
	EPSSPath               string
	KEVPath                string
	FailOnCopyleft         bool
	Score                  bool
	DepthDecay             float64
}

func (o Options) parseOptions() (sbom.ParseOptions, error) {
	infmt, err := sbom.ParseInputFormat(o.InputFormat)
	if err != nil {
		return sbom.ParseOptions{}, err
	}
	po := sbom.DefaultParseOptions()
	po.RootDir = o.RootDir
	po.NoFollow = o.NoFollow
	po.InputFormat = infmt
	if o.MaxFileBytes > 0 {
		po.MaxFileBytes = o.MaxFileBytes
	}
	return po, nil
}

func (o Options) buildOptions() (graph.BuildOptions, error) {
	scope, err := graph.ParseScope(o.Scope)
	if err != nil {
		return graph.BuildOptions{}, err
	}
	bo := graph.DefaultBuildOptions()
	bo.Scope = scope
	bo.IncludeContains = o.IncludeContains
	if o.MaxNodes > 0 {
		bo.MaxNodes = o.MaxNodes
	}
	if o.MaxEdges > 0 {
		bo.MaxEdges = o.MaxEdges
	}
	return bo, nil
}

func (o Options) formatType() (format.Format, error) {
	return format.ParseFormat(o.Format)
}

func applyPolicy(opts *Options, stderr io.Writer) (map[string]policy.Waiver, error) {
	if opts.PolicyPath == "" {
		return nil, nil
	}
	cfg, err := policy.LoadFile(opts.PolicyPath)
	if err != nil {
		return nil, wrapSanitizedErr(fmt.Errorf("failed to load policy %s: %w", opts.PolicyPath, err))
	}
	if !opts.HasScope && opts.Scope == "" && cfg.Scope != "" {
		opts.Scope = cfg.Scope
	}
	if !opts.IncludeContains && cfg.IncludeContains != nil {
		opts.IncludeContains = *cfg.IncludeContains
	}
	if !opts.HasFailOnImpact && cfg.FailOnImpact != nil {
		opts.HasFailOnImpact = true
		opts.FailOnImpact = *cfg.FailOnImpact
	}
	if !opts.HasFailOnNewHighImpact && cfg.FailOnNewHighImpact != nil {
		opts.HasFailOnNewHighImpact = true
		opts.FailOnNewHighImpact = *cfg.FailOnNewHighImpact
	}
	if !opts.HasFailOnVulnImpact && cfg.FailOnVulnImpact != nil {
		opts.HasFailOnVulnImpact = true
		opts.FailOnVulnImpact = *cfg.FailOnVulnImpact
	}
	if !opts.FailOnCycles && cfg.FailOnCycles != nil {
		opts.FailOnCycles = *cfg.FailOnCycles
	}
	if !opts.FailOnDangling && cfg.FailOnDangling != nil {
		opts.FailOnDangling = *cfg.FailOnDangling
	}
	if !opts.FailOnCopyleft && cfg.FailOnCopyleft != nil {
		opts.FailOnCopyleft = *cfg.FailOnCopyleft
	}
	if !opts.HasMinPURLCoverage && cfg.MinPURLCoverage != nil {
		opts.HasMinPURLCoverage = true
		opts.MinPURLCoverage = *cfg.MinPURLCoverage
	}
	waivers, warnings := cfg.ActiveWaivers(time.Now())
	writeWarnings(stderr, warnings, opts.Quiet)
	return waivers, nil
}

func loadVulns(opts Options, g *graph.Graph, stderr io.Writer) (*vuln.Report, error) {
	if opts.VulnReportPath == "" {
		return nil, nil
	}
	rep, findings, err := vuln.LoadFile(opts.VulnReportPath, opts.MaxFileBytes)
	if err != nil {
		return nil, wrapSanitizedErr(fmt.Errorf("failed to load vuln report %s: %w", opts.VulnReportPath, err))
	}
	vuln.Correlate(rep, findings, g)
	writeWarnings(stderr, rep.Warnings, opts.Quiet)
	return rep, nil
}

func loadIntel(opts Options) (*vuln.Intel, error) {
	if opts.EPSSPath == "" && opts.KEVPath == "" {
		return nil, nil
	}
	intel := &vuln.Intel{}
	if opts.EPSSPath != "" {
		epss, err := vuln.LoadEPSSFile(opts.EPSSPath, opts.MaxFileBytes)
		if err != nil {
			return nil, wrapSanitizedErr(fmt.Errorf("failed to load EPSS snapshot %s: %w", opts.EPSSPath, err))
		}
		intel.EPSS = epss
	}
	if opts.KEVPath != "" {
		kev, err := vuln.LoadKEVFile(opts.KEVPath, opts.MaxFileBytes)
		if err != nil {
			return nil, wrapSanitizedErr(fmt.Errorf("failed to load KEV catalog %s: %w", opts.KEVPath, err))
		}
		intel.KEV = kev
	}
	return intel, nil
}

func loadSBOM(file string, stdin io.Reader, opts Options) (*sbom.Document, error) {
	po, err := opts.parseOptions()
	if err != nil {
		return nil, err
	}
	if file == "-" {
		return sbom.ParseDocumentReader(stdin, po)
	}
	return sbom.ParseDocumentFile(file, po)
}

func writeOutput(stdout io.Writer, data []byte, opts Options) error {
	if opts.Output == "" || opts.Output == "-" {
		_, err := stdout.Write(data)
		return err
	}
	if err := safeout.WriteFile(opts.Output, data, safeout.WriteOptions{RootDir: opts.RootDir, Perm: 0o600}); err != nil {
		return wrapSanitizedErr(fmt.Errorf("failed to write output %s: %w", sanitize.Terminal(opts.Output), err))
	}
	return nil
}

type sanitizedError struct {
	msg   string
	cause error
}

func (e sanitizedError) Error() string { return e.msg }
func (e sanitizedError) Unwrap() error { return e.cause }

func wrapParseErr(file string, err error) error {
	return sanitizedError{
		msg:   fmt.Sprintf("failed to parse SBOM %s: %s", sanitize.Terminal(file), sanitize.Terminal(err.Error())),
		cause: err,
	}
}

func wrapSanitizedErr(err error) error {
	if err == nil {
		return nil
	}
	return sanitizedError{
		msg:   sanitize.Terminal(err.Error()),
		cause: err,
	}
}

func writeWarnings(stderr io.Writer, warnings []string, quiet bool) {
	if quiet {
		return
	}
	for _, w := range warnings {
		_, _ = fmt.Fprintf(stderr, "Warning: %s\n", sanitize.Terminal(w))
	}
}

func sortedMapKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// IsColorDisabled reports whether color output must be disabled based on the
// --no-color flag or a non-empty NO_COLOR environment variable (no-color.org).
func IsColorDisabled(flagNoColor bool) bool {
	return IsColorDisabledWithEnv(flagNoColor, os.LookupEnv)
}

// IsColorDisabledWithEnv evaluates color suppression using the supplied env lookup.
func IsColorDisabledWithEnv(flagNoColor bool, lookupEnv func(string) (string, bool)) bool {
	if flagNoColor {
		return true
	}
	if lookupEnv == nil {
		return false
	}
	val, ok := lookupEnv("NO_COLOR")
	return ok && val != ""
}

// WriteHeader writes a sanitized section header to w.
func WriteHeader(w io.Writer, title string, emoji string, opts Options) {
	_ = opts
	safeTitle := sanitize.Terminal(title)
	safeEmoji := sanitize.Terminal(emoji)
	if safeEmoji != "" {
		_, _ = fmt.Fprintf(w, "\n=== %s %s ===\n\n", safeEmoji, safeTitle)
	} else {
		_, _ = fmt.Fprintf(w, "\n=== %s ===\n\n", safeTitle)
	}
}

// WriteSection writes a sanitized subsection heading to w.
func WriteSection(w io.Writer, title string, emoji string, opts Options) {
	_ = opts
	safeTitle := sanitize.Terminal(title)
	safeEmoji := sanitize.Terminal(emoji)
	_, _ = fmt.Fprintln(w, "-----------------------------")
	if safeEmoji != "" {
		_, _ = fmt.Fprintf(w, "%s %s\n", safeEmoji, safeTitle)
	} else {
		_, _ = fmt.Fprintln(w, safeTitle)
	}
	_, _ = fmt.Fprintln(w, "-----------------------------")
}

// PrintHeader writes a sanitized header to stdout.
func PrintHeader(title string, emoji string) {
	WriteHeader(os.Stdout, title, emoji, Options{NoColor: IsColorDisabled(false)})
}

// PrintSection writes a sanitized subsection heading to stdout.
func PrintSection(title string, emoji string) {
	WriteSection(os.Stdout, title, emoji, Options{NoColor: IsColorDisabled(false)})
}
