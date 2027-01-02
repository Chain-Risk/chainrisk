/*
    Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

   http://www.apache.org/licenses/LICENSE-2.0
*/

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Chain-Risk/chainrisk/internal/cli"
	"github.com/Chain-Risk/chainrisk/internal/format"
	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sanitize"
	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

// Build metadata injected via -ldflags at release time.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// Process exit codes.
const (
	ExitOK            = 0 // Success
	ExitError         = 1 // Runtime, parse, or analysis error
	ExitUsage         = 2 // Invalid CLI usage or flags
	ExitPolicyFailed  = 3 // Policy threshold failed
	ExitLimitExceeded = 4 // Configured resource limit or timeout exceeded
)

// uniqueStringFlag enforces that a string flag is specified at most once.
type uniqueStringFlag struct {
	set   bool
	value string
}

func (f *uniqueStringFlag) String() string { return f.value }

func (f *uniqueStringFlag) Set(val string) error {
	if f.set {
		return errors.New("flag --target specified more than once")
	}
	f.set = true
	f.value = val
	return nil
}

type optionalIntFlag struct {
	set   bool
	value int
}

func (f *optionalIntFlag) String() string {
	if !f.set {
		return ""
	}
	return strconv.Itoa(f.value)
}

func (f *optionalIntFlag) Set(val string) error {
	n, err := strconv.Atoi(val)
	if err != nil {
		return fmt.Errorf("invalid integer value %q", val)
	}
	if n < 0 {
		return errors.New("value must be >= 0")
	}
	f.set = true
	f.value = n
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	root := flag.NewFlagSet("chainrisk", flag.ContinueOnError)
	root.SetOutput(io.Discard)

	var noColor bool
	root.BoolVar(&noColor, "no-color", false, "disable colored output (also respected via NO_COLOR)")

	if err := root.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeRootHelp(stderr)
			return ExitOK
		}
		writeError(stderr, err.Error())
		writeRootHelp(stderr)
		return ExitUsage
	}

	rest := root.Args()
	if len(rest) == 0 {
		writeError(stderr, "missing command")
		writeRootHelp(stderr)
		return ExitUsage
	}

	command := rest[0]
	cmdArgs := rest[1:]

	switch command {
	case "version":
		fs := newFlagSet("chainrisk version")
		fs.BoolVar(&noColor, "no-color", noColor, "disable colored output")
		if err := fs.Parse(cmdArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				writeVersionHelp(stderr)
				return ExitOK
			}
			writeError(stderr, err.Error())
			writeVersionHelp(stderr)
			return ExitUsage
		}
		if len(fs.Args()) > 0 {
			writeError(stderr, fmt.Sprintf("unexpected argument: %s", fs.Args()[0]))
			writeVersionHelp(stderr)
			return ExitUsage
		}
		_, _ = fmt.Fprintf(stdout, "chainrisk %s (commit: %s, date: %s)\n",
			sanitize.Terminal(Version),
			sanitize.Terminal(Commit),
			sanitize.Terminal(Date),
		)
		return ExitOK

	case "sbom-info", "inspect":
		fs := newFlagSet("chainrisk " + command)
		var opts cli.Options
		registerCommonFlags(fs, &opts, noColor)
		var minPURL optionalFloatFlag
		fs.BoolVar(&opts.FailOnCycles, "fail-on-cycles", false, "exit 3 when dependency cycles (SCCs) are detected")
		fs.BoolVar(&opts.FailOnDangling, "fail-on-dangling", false, "exit 3 when dangling relationships are detected")
		fs.Var(&minPURL, "min-purl-coverage", "exit 3 when PURL coverage % is below threshold")

		vf := commonValueFlags()
		vf["-min-purl-coverage"] = true
		vf["--min-purl-coverage"] = true

		files, err := parseFilesAndFlags(fs, cmdArgs, 1, vf)
		if err != nil {
			if errors.Is(err, flag.ErrHelp) {
				writeSBOMInfoHelp(stderr)
				return ExitOK
			}
			writeError(stderr, err.Error())
			writeSBOMInfoHelp(stderr)
			return ExitUsage
		}
		markExplicitCommonFlags(fs, &opts)
		if err := validateCommonOptions(&opts); err != nil {
			writeError(stderr, err.Error())
			writeSBOMInfoHelp(stderr)
			return ExitUsage
		}
		opts.HasMinPURLCoverage = minPURL.set
		opts.MinPURLCoverage = minPURL.value
		if err := cli.RunSBOMInfo(files[0], stdin, stdout, stderr, opts); err != nil {
			writeError(stderr, err.Error())
			return exitCodeForError(err)
		}
		return ExitOK

	case "blast":
		fs := newFlagSet("chainrisk blast")
		var opts cli.Options
		registerCommonFlags(fs, &opts, noColor)
		var target uniqueStringFlag
		var failOnImpact optionalIntFlag
		var failOnVulnImpact optionalIntFlag
		fs.Var(&target, "target", "target dependency (SPDXID, PURL, name@version, or unique name)")
		fs.IntVar(&opts.MaxDepth, "max-depth", 0, "maximum BFS traversal depth (0 unlimited)")
		fs.DurationVar(&opts.Timeout, "timeout", 0, "traversal timeout (e.g. 5s; 0 unlimited)")
		fs.BoolVar(&opts.Score, "score", false, "compute 0-100 offline reachability risk score")
		fs.Float64Var(&opts.DepthDecay, "depth-decay", graph.DefaultDepthDecay, "per-hop risk attenuation factor in (0, 1]")
		fs.StringVar(&opts.EPSSPath, "epss", "", "path to offline FIRST EPSS CSV/JSON snapshot")
		fs.StringVar(&opts.KEVPath, "kev", "", "path to offline CISA KEV JSON catalog")
		fs.Var(&failOnImpact, "fail-on-impact", "exit 3 when total downstream impact >= N")
		fs.Var(&failOnVulnImpact, "fail-on-vuln-impact", "exit 3 when vulnerable target downstream impact >= N")

		vf := commonValueFlags()
		for _, k := range []string{"-target", "--target", "-max-depth", "--max-depth", "-timeout", "--timeout", "-depth-decay", "--depth-decay", "-epss", "--epss", "-kev", "--kev", "-fail-on-impact", "--fail-on-impact", "-fail-on-vuln-impact", "--fail-on-vuln-impact"} {
			vf[k] = true
		}

		files, err := parseFilesAndFlags(fs, cmdArgs, 1, vf)
		if err != nil {
			if errors.Is(err, flag.ErrHelp) {
				writeBlastHelp(stderr)
				return ExitOK
			}
			writeError(stderr, err.Error())
			writeBlastHelp(stderr)
			return ExitUsage
		}
		markExplicitCommonFlags(fs, &opts)
		if err := validateCommonOptions(&opts); err != nil {
			writeError(stderr, err.Error())
			writeBlastHelp(stderr)
			return ExitUsage
		}
		if opts.MaxDepth < 0 || opts.Timeout < 0 {
			writeError(stderr, "--max-depth and --timeout must be >= 0")
			writeBlastHelp(stderr)
			return ExitUsage
		}
		if opts.DepthDecay <= 0 || opts.DepthDecay > 1 {
			writeError(stderr, "--depth-decay must be in (0, 1]")
			writeBlastHelp(stderr)
			return ExitUsage
		}
		if !target.set || target.value == "" {
			writeError(stderr, "--target is required")
			writeBlastHelp(stderr)
			return ExitUsage
		}
		opts.HasFailOnImpact = failOnImpact.set
		opts.FailOnImpact = failOnImpact.value
		opts.HasFailOnVulnImpact = failOnVulnImpact.set
		opts.FailOnVulnImpact = failOnVulnImpact.value

		if err := cli.RunBlast(files[0], target.value, stdin, stdout, stderr, opts); err != nil {
			writeError(stderr, err.Error())
			return exitCodeForError(err)
		}
		return ExitOK

	case "metrics":
		fs := newFlagSet("chainrisk metrics")
		var opts cli.Options
		registerCommonFlags(fs, &opts, noColor)
		fs.IntVar(&opts.Top, "top", 5, "number of top chokepoints and risky packages to show")
		fs.IntVar(&opts.MaxDepth, "max-depth", 0, "maximum BFS traversal depth (0 unlimited)")
		fs.DurationVar(&opts.Timeout, "timeout", 0, "traversal timeout (e.g. 5s; 0 unlimited)")
		fs.Float64Var(&opts.DepthDecay, "depth-decay", graph.DefaultDepthDecay, "per-hop risk attenuation factor in (0, 1]")
		fs.StringVar(&opts.EPSSPath, "epss", "", "path to offline FIRST EPSS CSV/JSON snapshot")
		fs.StringVar(&opts.KEVPath, "kev", "", "path to offline CISA KEV JSON catalog")
		fs.BoolVar(&opts.FailOnCopyleft, "fail-on-copyleft", false, "exit 3 when copyleft-licensed packages are detected")

		vf := commonValueFlags()
		for _, k := range []string{"-top", "--top", "-max-depth", "--max-depth", "-timeout", "--timeout", "-depth-decay", "--depth-decay", "-epss", "--epss", "-kev", "--kev"} {
			vf[k] = true
		}

		files, err := parseFilesAndFlags(fs, cmdArgs, 1, vf)
		if err != nil {
			if errors.Is(err, flag.ErrHelp) {
				writeMetricsHelp(stderr)
				return ExitOK
			}
			writeError(stderr, err.Error())
			writeMetricsHelp(stderr)
			return ExitUsage
		}
		markExplicitCommonFlags(fs, &opts)
		if err := validateCommonOptions(&opts); err != nil {
			writeError(stderr, err.Error())
			writeMetricsHelp(stderr)
			return ExitUsage
		}
		if opts.Top < 0 || opts.MaxDepth < 0 || opts.Timeout < 0 {
			writeError(stderr, "--top, --max-depth, and --timeout must be >= 0")
			writeMetricsHelp(stderr)
			return ExitUsage
		}
		if opts.DepthDecay <= 0 || opts.DepthDecay > 1 {
			writeError(stderr, "--depth-decay must be in (0, 1]")
			writeMetricsHelp(stderr)
			return ExitUsage
		}
		if err := cli.RunMetrics(files[0], stdin, stdout, stderr, opts); err != nil {
			writeError(stderr, err.Error())
			return exitCodeForError(err)
		}
		return ExitOK

	case "fleet":
		fs := newFlagSet("chainrisk fleet")
		var opts cli.Options
		registerCommonFlags(fs, &opts, noColor)
		fs.IntVar(&opts.Top, "top", 10, "number of shared packages to show")
		fs.IntVar(&opts.MaxDepth, "max-depth", 0, "maximum BFS traversal depth (0 unlimited)")
		fs.DurationVar(&opts.Timeout, "timeout", 0, "traversal timeout (e.g. 5s; 0 unlimited)")
		if err := fs.Parse(cmdArgs); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				writeFleetHelp(stderr)
				return ExitOK
			}
			writeError(stderr, err.Error())
			writeFleetHelp(stderr)
			return ExitUsage
		}
		markExplicitCommonFlags(fs, &opts)
		if err := validateCommonOptions(&opts); err != nil {
			writeError(stderr, err.Error())
			writeFleetHelp(stderr)
			return ExitUsage
		}
		if len(fs.Args()) == 0 {
			writeError(stderr, "fleet requires at least one SBOM file or directory")
			writeFleetHelp(stderr)
			return ExitUsage
		}
		if err := cli.RunFleet(fs.Args(), stdout, stderr, opts); err != nil {
			writeError(stderr, err.Error())
			return exitCodeForError(err)
		}
		return ExitOK

	case "chokepoints":
		fs := newFlagSet("chainrisk chokepoints")
		var opts cli.Options
		registerCommonFlags(fs, &opts, noColor)
		var failOnVulnImpact optionalIntFlag
		fs.IntVar(&opts.Top, "top", 10, "number of top chokepoints to display")
		fs.IntVar(&opts.MaxDepth, "max-depth", 0, "maximum BFS traversal depth (0 unlimited)")
		fs.DurationVar(&opts.Timeout, "timeout", 0, "traversal timeout (e.g. 5s; 0 unlimited)")
		fs.Var(&failOnVulnImpact, "fail-on-vuln-impact", "exit 3 when a vulnerable chokepoint impact >= N")

		vf := commonValueFlags()
		for _, k := range []string{"-top", "--top", "-max-depth", "--max-depth", "-timeout", "--timeout", "-fail-on-vuln-impact", "--fail-on-vuln-impact"} {
			vf[k] = true
		}

		files, err := parseFilesAndFlags(fs, cmdArgs, 1, vf)
		if err != nil {
			if errors.Is(err, flag.ErrHelp) {
				writeChokepointsHelp(stderr)
				return ExitOK
			}
			writeError(stderr, err.Error())
			writeChokepointsHelp(stderr)
			return ExitUsage
		}
		markExplicitCommonFlags(fs, &opts)
		if err := validateCommonOptions(&opts); err != nil {
			writeError(stderr, err.Error())
			writeChokepointsHelp(stderr)
			return ExitUsage
		}
		if opts.Top < 0 || opts.MaxDepth < 0 || opts.Timeout < 0 {
			writeError(stderr, "--top, --max-depth, and --timeout must be >= 0")
			writeChokepointsHelp(stderr)
			return ExitUsage
		}
		opts.HasFailOnVulnImpact = failOnVulnImpact.set
		opts.FailOnVulnImpact = failOnVulnImpact.value
		if err := cli.RunChokepoints(files[0], stdin, stdout, stderr, opts); err != nil {
			writeError(stderr, err.Error())
			return exitCodeForError(err)
		}
		return ExitOK

	case "diff":
		fs := newFlagSet("chainrisk diff")
		var opts cli.Options
		registerCommonFlags(fs, &opts, noColor)
		var failOnHigh optionalIntFlag
		fs.Var(&failOnHigh, "fail-on-new-high-impact", "exit 3 when any new/increased package impact >= N")
		fs.IntVar(&opts.MaxDepth, "max-depth", 0, "maximum BFS traversal depth (0 unlimited)")
		fs.DurationVar(&opts.Timeout, "timeout", 0, "traversal timeout (e.g. 5s; 0 unlimited)")

		vf := commonValueFlags()
		for _, k := range []string{"-fail-on-new-high-impact", "--fail-on-new-high-impact", "-max-depth", "--max-depth", "-timeout", "--timeout"} {
			vf[k] = true
		}

		files, err := parseFilesAndFlags(fs, cmdArgs, 2, vf)
		if err != nil {
			if errors.Is(err, flag.ErrHelp) {
				writeDiffHelp(stderr)
				return ExitOK
			}
			writeError(stderr, err.Error())
			writeDiffHelp(stderr)
			return ExitUsage
		}
		markExplicitCommonFlags(fs, &opts)
		if err := validateCommonOptions(&opts); err != nil {
			writeError(stderr, err.Error())
			writeDiffHelp(stderr)
			return ExitUsage
		}
		if opts.MaxDepth < 0 || opts.Timeout < 0 {
			writeError(stderr, "--max-depth and --timeout must be >= 0")
			writeDiffHelp(stderr)
			return ExitUsage
		}
		if files[0] == "-" && files[1] == "-" {
			writeError(stderr, "stdin '-' may only be used for one side of diff")
			writeDiffHelp(stderr)
			return ExitUsage
		}
		opts.HasFailOnNewHighImpact = failOnHigh.set
		opts.FailOnNewHighImpact = failOnHigh.value

		if err := cli.RunDiff(files[0], files[1], stdin, stdout, stderr, opts); err != nil {
			writeError(stderr, err.Error())
			return exitCodeForError(err)
		}
		return ExitOK

	case "policy":
		if len(cmdArgs) == 0 || cmdArgs[0] == "-h" || cmdArgs[0] == "--help" {
			writePolicyHelp(stderr)
			if len(cmdArgs) == 0 {
				return ExitUsage
			}
			return ExitOK
		}
		sub := cmdArgs[0]
		if sub != "check" && sub != "explain" {
			writeError(stderr, fmt.Sprintf("unknown policy subcommand: %s (allowed: check, explain)", sub))
			writePolicyHelp(stderr)
			return ExitUsage
		}
		fs := newFlagSet("chainrisk policy " + sub)
		var opts cli.Options
		opts.ToolVersion = Version
		fs.BoolVar(&opts.NoColor, "no-color", noColor, "disable colored output")
		fs.StringVar(&opts.Format, "format", "text", "output format: text, json")
		fs.StringVar(&opts.Output, "output", "", "write output atomically to path, or '-' for stdout")
		fs.StringVar(&opts.RootDir, "root-dir", "", "confine output writes to directory (os.Root)")
		fs.BoolVar(&opts.Quiet, "quiet", false, "suppress non-fatal warnings on stderr")
		var failOnExpired bool
		if sub == "check" {
			fs.BoolVar(&failOnExpired, "fail-on-expired", false, "exit 3 when expired waivers are present")
		}
		vf := map[string]bool{
			"-format": true, "--format": true,
			"-output": true, "--output": true,
			"-root-dir": true, "--root-dir": true,
		}
		files, err := parseFilesAndFlags(fs, cmdArgs[1:], 1, vf)
		if err != nil {
			if errors.Is(err, flag.ErrHelp) {
				writePolicyHelp(stderr)
				return ExitOK
			}
			writeError(stderr, err.Error())
			writePolicyHelp(stderr)
			return ExitUsage
		}
		opts.NoColor = cli.IsColorDisabled(opts.NoColor)
		if opts.Format != "text" && opts.Format != "json" {
			writeError(stderr, fmt.Sprintf("invalid format %q for policy %s (allowed: text, json)", opts.Format, sub))
			return ExitUsage
		}
		if err := cli.RunPolicy(sub, files[0], stdout, stderr, opts, failOnExpired, time.Time{}); err != nil {
			writeError(stderr, err.Error())
			return exitCodeForError(err)
		}
		return ExitOK

	case "completion":
		if len(cmdArgs) == 1 && (cmdArgs[0] == "-h" || cmdArgs[0] == "--help") {
			_, _ = fmt.Fprintln(stderr, "Usage: chainrisk completion <bash|zsh|fish>")
			return ExitOK
		}
		if len(cmdArgs) != 1 {
			writeError(stderr, "usage: chainrisk completion <bash|zsh|fish>")
			return ExitUsage
		}
		if err := cli.WriteCompletion(stdout, cmdArgs[0]); err != nil {
			writeError(stderr, err.Error())
			return ExitUsage
		}
		return ExitOK

	default:
		if strings.EqualFold(command, "oswald") {
			_, _ = fmt.Fprint(stdout, `
      .---.
    .'     '.     Oswald the Octopus says:
   /  o   o  \    "I have 8 arms, 3 hearts, and ZERO external dependencies.
  |   \___/   |    I hug your dependency graph so tightly that even a
   \         /     sneaky transitive patch bump can't ink its way past me!"
  ~^~^~^~^~^~^~
`)
			return ExitOK
		}
		writeError(stderr, fmt.Sprintf("unknown command: %s", command))
		writeRootHelp(stderr)
		return ExitUsage
	}
}

type optionalFloatFlag struct {
	set   bool
	value float64
}

func (f *optionalFloatFlag) String() string {
	if !f.set {
		return ""
	}
	return strconv.FormatFloat(f.value, 'f', -1, 64)
}

func (f *optionalFloatFlag) Set(val string) error {
	v, err := strconv.ParseFloat(val, 64)
	if err != nil {
		return fmt.Errorf("invalid percentage value %q", val)
	}
	if v < 0 || v > 100 {
		return errors.New("percentage must be between 0 and 100")
	}
	f.set = true
	f.value = v
	return nil
}

func registerCommonFlags(fs *flag.FlagSet, opts *cli.Options, defaultNoColor bool) {
	opts.ToolVersion = Version
	fs.BoolVar(&opts.NoColor, "no-color", defaultNoColor, "disable colored output")
	fs.StringVar(&opts.RootDir, "root-dir", "", "confine file reads/writes to directory (os.Root)")
	fs.BoolVar(&opts.NoFollow, "no-follow", false, "refuse to follow symlinks on input files")
	fs.Int64Var(&opts.MaxFileBytes, "max-file-size", 0, "max SBOM input size in bytes (0 uses 64 MiB default)")
	fs.StringVar(&opts.Scope, "scope", "", "dependency scope: runtime, dev, build, all (default: runtime)")
	fs.BoolVar(&opts.IncludeContains, "include-contains", false, "include CONTAINS relationships in dependency graph")
	fs.IntVar(&opts.MaxNodes, "max-nodes", 0, "max graph nodes (0 uses 250000 default)")
	fs.IntVar(&opts.MaxEdges, "max-edges", 0, "max graph edges (0 uses 1000000 default)")
	fs.StringVar(&opts.Format, "format", string(format.FormatText), "output format: text, json, sarif, mermaid, markdown, dot")
	fs.BoolVar(&opts.ShowPaths, "show-paths", false, "include shortest paths in text blast output")
	fs.BoolVar(&opts.Quiet, "quiet", false, "suppress non-fatal diagnostic warnings on stderr")
	fs.StringVar(&opts.Output, "output", "", "write output to path (atomic, symlink-safe) or '-' for stdout")
	fs.IntVar(&opts.MaxDiagramNodes, "max-diagram-nodes", format.DefaultMaxDiagramNodes, "max nodes in Mermaid/DOT diagrams")
	fs.StringVar(&opts.InputFormat, "input-format", string(sbom.InputFormatAuto), "input SBOM format: auto, spdx, spdx3, cyclonedx")
	fs.StringVar(&opts.PolicyPath, "policy", "", "path to .chainrisk.json policy config and waivers")
	fs.StringVar(&opts.VulnReportPath, "vuln-report", "", "path to offline Trivy, Grype, OSV, or OpenVEX JSON report")
}

func markExplicitCommonFlags(fs *flag.FlagSet, opts *cli.Options) {
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "scope" {
			opts.HasScope = true
		}
	})
}

func validateCommonOptions(opts *cli.Options) error {
	opts.NoColor = cli.IsColorDisabled(opts.NoColor)
	if opts.MaxFileBytes < 0 {
		return errors.New("--max-file-size must be >= 0")
	}
	if opts.MaxNodes < 0 || opts.MaxEdges < 0 {
		return errors.New("--max-nodes and --max-edges must be >= 0")
	}
	if opts.MaxDiagramNodes < 0 {
		return errors.New("--max-diagram-nodes must be >= 0")
	}
	if opts.HasScope && opts.Scope == "" {
		return errors.New(`invalid scope "" (allowed: runtime, dev, build, all)`)
	}
	if _, err := graph.ParseScope(opts.Scope); err != nil {
		return err
	}
	if _, err := format.ParseFormat(opts.Format); err != nil {
		return err
	}
	if _, err := sbom.ParseInputFormat(opts.InputFormat); err != nil {
		return err
	}
	return nil
}

func commonValueFlags() map[string]bool {
	return map[string]bool{
		"-root-dir":           true,
		"--root-dir":          true,
		"-max-file-size":      true,
		"--max-file-size":     true,
		"-scope":              true,
		"--scope":             true,
		"-max-nodes":          true,
		"--max-nodes":         true,
		"-max-edges":          true,
		"--max-edges":         true,
		"-format":             true,
		"--format":            true,
		"-output":             true,
		"--output":            true,
		"-max-diagram-nodes":  true,
		"--max-diagram-nodes": true,
		"-input-format":       true,
		"--input-format":      true,
		"-policy":             true,
		"--policy":            true,
		"-vuln-report":        true,
		"--vuln-report":       true,
	}
}

func exitCodeForError(err error) int {
	switch {
	case errors.Is(err, cli.ErrPolicyFailed):
		return ExitPolicyFailed
	case errors.Is(err, sbom.ErrLimitExceeded), errors.Is(err, graph.ErrLimitExceeded):
		return ExitLimitExceeded
	default:
		return ExitError
	}
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// parseFilesAndFlags parses exactly wantFiles required positional <file> arguments
// (allowing single "-" for stdin and flag-shaped filenames after "--") while
// permitting known flags either before or after positional arguments.
func parseFilesAndFlags(fs *flag.FlagSet, args []string, wantFiles int, valueFlags map[string]bool) ([]string, error) {
	files := make([]string, 0, wantFiles)
	cur := args
	afterDoubleDash := false

	for len(files) < wantFiles {
		if !afterDoubleDash {
			if err := fs.Parse(cur); err != nil {
				return nil, err
			}
			rest := fs.Args()
			if len(rest) == 0 {
				return nil, fmt.Errorf("missing <file> argument (%d required)", wantFiles)
			}
			consumed := len(cur) - len(rest)
			afterDoubleDash = stoppedAtTerminator(cur, consumed, valueFlags)
			cur = rest
		} else if len(cur) == 0 {
			return nil, fmt.Errorf("missing <file> argument (%d required)", wantFiles)
		}

		f := cur[0]
		if !afterDoubleDash && f != "-" && strings.HasPrefix(f, "-") {
			return nil, fmt.Errorf("invalid file argument %s (use -- before flag-shaped filenames)", f)
		}
		files = append(files, f)
		cur = cur[1:]
	}

	if len(cur) == 0 {
		return files, nil
	}
	if afterDoubleDash {
		return nil, fmt.Errorf("unexpected argument: %s", cur[0])
	}
	if err := fs.Parse(cur); err != nil {
		return nil, err
	}
	if extra := fs.Args(); len(extra) > 0 {
		return nil, fmt.Errorf("unexpected argument: %s", extra[0])
	}
	return files, nil
}

func stoppedAtTerminator(args []string, consumed int, valueFlags map[string]bool) bool {
	if consumed == 0 || args[consumed-1] != "--" {
		return false
	}
	if consumed >= 2 && valueFlags[args[consumed-2]] {
		return false
	}
	return true
}

func writeError(w io.Writer, msg string) {
	_, _ = fmt.Fprintf(w, "Error: %s\n", sanitize.Terminal(msg))
}

func writeRootHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  chainrisk [global flags] <command> [options]

Commands:
  sbom-info <file>              Inspect SBOM packages and dependency graph
  inspect <file>                Alias for sbom-info
  blast <file> --target=<dep>   Analyze downstream blast radius for a dependency
  chokepoints <file>            Rank highest-impact packages in the graph
  diff <base> <head>            Compare downstream impact between two SBOMs
  metrics <file>                Display developer metrics, charts, and insights
  fleet <file|dir>...           Analyze shared dependencies across multiple SBOMs
  policy <check|explain> <file> Validate or explain a .chainrisk.json policy file
  completion <bash|zsh|fish>    Generate shell completion script
  version                       Print version, commit, and build date

Global Flags:
  --no-color                    Disable colored output (also respects NO_COLOR)
  -h, --help                    Show help

Input:
  Use '-' as <file> to read from stdin (one side only for diff).
  Use '--' before filenames that begin with '-'.

Exit Codes:
  0  Success
  1  Runtime, parse, or analysis error (including unknown/ambiguous target)
  2  Invalid usage or flags
  3  Policy threshold failed (uses >= N)
  4  Configured resource limit or timeout exceeded
`)
}

func writeSBOMInfoHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  chainrisk sbom-info [options] <file>
  chainrisk inspect [options] <file>

Options:
  --format=<fmt>           Output format: text, json, sarif, mermaid, markdown, dot (default: text)
  --input-format=<fmt>     Input format: auto, spdx, spdx3, cyclonedx (default: auto)
  --output=<path>          Write output atomically to <path>, or '-' for stdout
  --max-diagram-nodes=<N>  Max nodes in Mermaid/DOT output (default: 50)
  --include-contains       Include CONTAINS relationships in dependency graph
  --policy=<path>          Path to .chainrisk.json policy config and waivers
  --fail-on-cycles         Exit 3 when dependency cycles (SCCs) are detected
  --fail-on-dangling       Exit 3 when dangling relationships are detected
  --min-purl-coverage=<P>  Exit 3 when PURL coverage % is below P
  --quiet                  Suppress non-fatal warnings on stderr
  --scope=<scope>          Dependency scope: runtime, dev, build, all (default: runtime)
  --root-dir=<dir>         Confine input/output paths to <dir> (relative path required)
  --no-follow              Refuse to follow symlinks on input files
  --max-file-size=<bytes>  Maximum input size in bytes (default: 67108864 / 64 MiB)
  --max-nodes=<N>          Maximum graph nodes (default: 250000)
  --max-edges=<N>          Maximum graph edges (default: 1000000)
  --no-color               Disable colored output (also respects NO_COLOR)
  -h, --help               Show help

Input:
  <file>  Path to SPDX 2.3, SPDX 3.0 JSON-LD, or CycloneDX 1.4-1.7 JSON file, or '-' for stdin.

Exit Codes:
  0  Success | 1  Error | 2  Usage | 3  Policy failed | 4  Limit exceeded
`)
}

func writeBlastHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  chainrisk blast [options] <file> --target=<dependency>
  chainrisk blast [options] --target <dependency> <file>

Options:
  --target=<dep>              Target dependency (SPDXID, PURL, name@version, or unique name; required once)
  --format=<fmt>              Output format: text, json, sarif, mermaid, markdown, dot (default: text)
  --input-format=<fmt>        Input format: auto, spdx, spdx3, cyclonedx (default: auto)
  --output=<path>             Write output atomically to <path>, or '-' for stdout
  --show-paths                Print shortest impact paths in text output
  --score                     Compute 0-100 offline reachability risk score
  --depth-decay=<f>           Per-hop risk attenuation factor in (0, 1] (default: 0.7)
  --max-diagram-nodes=<N>     Max nodes in Mermaid/DOT output (default: 50)
  --include-contains          Include CONTAINS relationships in dependency graph
  --policy=<path>             Path to .chainrisk.json policy config and waivers
  --vuln-report=<path>        Path to offline Trivy, Grype, OSV, or OpenVEX JSON report
  --epss=<path>               Path to offline FIRST EPSS CSV/JSON snapshot
  --kev=<path>                Path to offline CISA KEV JSON catalog
  --fail-on-impact=<N>        Exit 3 when total downstream impact >= N (excludes target)
  --fail-on-vuln-impact=<N>   Exit 3 when vulnerable target downstream impact >= N
  --quiet                     Suppress non-fatal warnings on stderr
  --scope=<scope>             Dependency scope: runtime, dev, build, all (default: runtime)
  --max-depth=<N>             Maximum BFS traversal depth (0 unlimited)
  --timeout=<dur>             Traversal timeout, e.g. 5s (0 unlimited)
  --root-dir=<dir>            Confine input/output paths to <dir> (relative path required)
  --no-follow                 Refuse to follow symlinks on input files
  --max-file-size=<bytes>     Maximum input size in bytes (default: 67108864 / 64 MiB)
  --max-nodes=<N>             Maximum graph nodes (default: 250000)
  --max-edges=<N>             Maximum graph edges (default: 1000000)
  --no-color                  Disable colored output (also respects NO_COLOR)
  -h, --help                  Show help

Input:
  <file>  Path to SPDX 2.3, SPDX 3.0 JSON-LD, or CycloneDX 1.4-1.7 JSON file, or '-' for stdin.

Exit Codes:
  0  Success | 1  Error | 2  Usage | 3  Policy failed (>= N) | 4  Limit exceeded
`)
}

func writeMetricsHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  chainrisk metrics [options] <file>

Options:
  --top=<N>                  Number of top chokepoints and risky packages to show (default: 5)
  --format=<fmt>             Output format: text, json, markdown, sarif, mermaid, dot (default: text)
  --input-format=<fmt>       Input format: auto, spdx, spdx3, cyclonedx (default: auto)
  --output=<path>            Write output atomically to <path>, or '-' for stdout
  --depth-decay=<f>          Per-hop risk attenuation factor in (0, 1] (default: 0.7)
  --max-diagram-nodes=<N>    Max nodes in Mermaid/DOT output (default: 50)
  --include-contains         Include CONTAINS relationships in dependency graph
  --policy=<path>            Path to .chainrisk.json policy config and waivers
  --vuln-report=<path>       Path to offline Trivy, Grype, OSV, or OpenVEX JSON report
  --epss=<path>              Path to offline FIRST EPSS CSV/JSON snapshot
  --kev=<path>               Path to offline CISA KEV JSON catalog
  --fail-on-copyleft         Exit 3 when copyleft-licensed packages are detected
  --quiet                    Suppress non-fatal warnings on stderr
  --scope=<scope>            Dependency scope: runtime, dev, build, all (default: runtime)
  --max-depth=<N>            Maximum BFS traversal depth (0 unlimited)
  --timeout=<dur>            Traversal timeout, e.g. 5s (0 unlimited)
  --root-dir=<dir>           Confine input/output paths to <dir> (relative path required)
  --no-follow                Refuse to follow symlinks on input files
  --max-file-size=<bytes>    Maximum input size in bytes (default: 67108864 / 64 MiB)
  --max-nodes=<N>            Maximum graph nodes (default: 250000)
  --max-edges=<N>            Maximum graph edges (default: 1000000)
  --no-color                 Disable colored output (also respects NO_COLOR)
  -h, --help                 Show help

Input:
  <file>  Path to SPDX 2.3, SPDX 3.0 JSON-LD, or CycloneDX 1.4-1.7 JSON file, or '-' for stdin.

Exit Codes:
  0  Success | 1  Error | 2  Usage | 3  Policy failed (--fail-on-copyleft) | 4  Limit exceeded
`)
}

func writeChokepointsHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  chainrisk chokepoints [options] <file>

Options:
  --top=<N>                  Number of top chokepoints to show (default: 10)
  --format=<fmt>             Output format: text, json, sarif, mermaid, markdown, dot (default: text)
  --input-format=<fmt>       Input format: auto, spdx, spdx3, cyclonedx (default: auto)
  --output=<path>            Write output atomically to <path>, or '-' for stdout
  --max-diagram-nodes=<N>    Max nodes in Mermaid/DOT output (default: 50)
  --include-contains         Include CONTAINS relationships in dependency graph
  --policy=<path>            Path to .chainrisk.json policy config and waivers
  --vuln-report=<path>       Path to offline Trivy, Grype, OSV, or OpenVEX JSON report
  --fail-on-vuln-impact=<N>  Exit 3 when a vulnerable chokepoint impact >= N
  --quiet                    Suppress non-fatal warnings on stderr
  --scope=<scope>            Dependency scope: runtime, dev, build, all (default: runtime)
  --max-depth=<N>            Maximum BFS traversal depth (0 unlimited)
  --timeout=<dur>            Traversal timeout, e.g. 5s (0 unlimited)
  --root-dir=<dir>           Confine input/output paths to <dir> (relative path required)
  --no-follow                Refuse to follow symlinks on input files
  --max-file-size=<bytes>    Maximum input size in bytes (default: 67108864 / 64 MiB)
  --max-nodes=<N>            Maximum graph nodes (default: 250000)
  --max-edges=<N>            Maximum graph edges (default: 1000000)
  --no-color                 Disable colored output (also respects NO_COLOR)
  -h, --help                 Show help

Exit Codes:
  0  Success | 1  Error | 2  Usage | 3  Policy failed | 4  Limit exceeded
`)
}

func writeDiffHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  chainrisk diff [options] <base> <head>

Options:
  --fail-on-new-high-impact=<N>  Exit 3 when any new/increased package impact >= N
  --format=<fmt>                 Output format: text, json, sarif, mermaid, markdown, dot (default: text)
  --input-format=<fmt>           Input format: auto, spdx, spdx3, cyclonedx (default: auto)
  --output=<path>                Write output atomically to <path>, or '-' for stdout
  --max-diagram-nodes=<N>        Max nodes in Mermaid/DOT output (default: 50)
  --include-contains             Include CONTAINS relationships in dependency graph
  --policy=<path>                Path to .chainrisk.json policy config and waivers
  --quiet                        Suppress non-fatal warnings on stderr
  --scope=<scope>                Dependency scope: runtime, dev, build, all (default: runtime)
  --max-depth=<N>                Maximum BFS traversal depth (0 unlimited)
  --timeout=<dur>                Traversal timeout, e.g. 5s (0 unlimited)
  --root-dir=<dir>               Confine input/output paths to <dir> (relative path required)
  --no-follow                    Refuse to follow symlinks on input files
  --max-file-size=<bytes>        Maximum input size in bytes (default: 67108864 / 64 MiB)
  --max-nodes=<N>                Maximum graph nodes (default: 250000)
  --max-edges=<N>                Maximum graph edges (default: 1000000)
  --no-color                     Disable colored output (also respects NO_COLOR)
  -h, --help                     Show help

Input:
  '-' may be used for either <base> or <head>, not both.

Exit Codes:
  0  Success | 1  Error | 2  Usage | 3  Policy failed (>= N) | 4  Limit exceeded
`)
}

func writeVersionHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  chainrisk version [options]

Options:
  --no-color    Disable colored output (also respects NO_COLOR)
  -h, --help    Show help

Exit Codes:
  0  Success
  2  Invalid usage or flags
`)
}

func writePolicyHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  chainrisk policy check [options] <file>
  chainrisk policy explain [options] <file>

Options:
  --format=<fmt>     Output format: text, json (default: text)
  --fail-on-expired  check: exit 3 when expired waivers are present
  --output=<path>    Write output atomically to <path>, or '-' for stdout
  --root-dir=<dir>   Confine output writes to <dir> (relative path required)
  --quiet            Suppress non-fatal warnings on stderr
  --no-color         Disable colored output (also respects NO_COLOR)
  -h, --help         Show help

Exit Codes:
  0  Success | 1  Invalid policy / error | 2  Usage | 3  Expired waivers (--fail-on-expired)
`)
}

func writeFleetHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  chainrisk fleet [options] <file|dir> [file|dir ...]

Options:
  --top=<N>               Number of shared dependencies to show (default: 10)
  --format=<fmt>          Output format: text, json, markdown (default: text)
  --input-format=<fmt>    Input format: auto, spdx, spdx3, cyclonedx (default: auto)
  --scope=<scope>         Dependency scope: runtime, dev, build, all (default: runtime)
  --include-contains      Include CONTAINS relationships in dependency graph
  --output=<path>         Write output atomically to <path>, or '-' for stdout
  --root-dir=<dir>        Confine input/output paths to <dir> (relative path required)
  --no-follow             Refuse to follow symlinks on input files
  --quiet                 Suppress non-fatal warnings on stderr
  --no-color              Disable colored output (also respects NO_COLOR)
  -h, --help              Show help

Exit Codes:
  0  Success | 1  Error | 2  Usage | 4  Limit exceeded
`)
}
