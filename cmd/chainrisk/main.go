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

	"github.com/Chain-Risk/chainrisk/internal/cli"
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
		registerInputFlags(fs, &opts, noColor)

		file, err := parseSingleFileAndFlags(fs, cmdArgs, inputValueFlags())
		if err != nil {
			if errors.Is(err, flag.ErrHelp) {
				writeSBOMInfoHelp(stderr)
				return ExitOK
			}
			writeError(stderr, err.Error())
			writeSBOMInfoHelp(stderr)
			return ExitUsage
		}
		if err := validateCommonOptions(&opts); err != nil {
			writeError(stderr, err.Error())
			writeSBOMInfoHelp(stderr)
			return ExitUsage
		}
		opts.NoColor = cli.IsColorDisabled(opts.NoColor)
		if err := cli.RunSBOMInfo(file, stdin, stdout, stderr, opts); err != nil {
			writeError(stderr, err.Error())
			return exitCodeForError(err)
		}
		return ExitOK

	case "blast":
		fs := newFlagSet("chainrisk blast")
		var opts cli.Options
		registerInputFlags(fs, &opts, noColor)
		var target uniqueStringFlag
		var failOnImpact optionalIntFlag
		fs.Var(&target, "target", "target dependency (SPDXID, PURL, name@version, or unique name)")
		fs.IntVar(&opts.MaxDepth, "max-depth", 0, "maximum BFS traversal depth (0 unlimited)")
		fs.DurationVar(&opts.Timeout, "timeout", 0, "traversal timeout (e.g. 5s; 0 unlimited)")
		fs.Var(&failOnImpact, "fail-on-impact", "exit 3 when total downstream impact >= N")

		vf := inputValueFlags()
		for _, k := range []string{"-target", "--target", "-max-depth", "--max-depth", "-timeout", "--timeout", "-fail-on-impact", "--fail-on-impact"} {
			vf[k] = true
		}

		file, err := parseSingleFileAndFlags(fs, cmdArgs, vf)
		if err != nil {
			if errors.Is(err, flag.ErrHelp) {
				writeBlastHelp(stderr)
				return ExitOK
			}
			writeError(stderr, err.Error())
			writeBlastHelp(stderr)
			return ExitUsage
		}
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
		if !target.set || target.value == "" {
			writeError(stderr, "--target is required")
			writeBlastHelp(stderr)
			return ExitUsage
		}
		opts.HasFailOnImpact = failOnImpact.set
		opts.FailOnImpact = failOnImpact.value
		opts.NoColor = cli.IsColorDisabled(opts.NoColor)

		if err := cli.RunBlast(file, target.value, stdin, stdout, stderr, opts); err != nil {
			writeError(stderr, err.Error())
			return exitCodeForError(err)
		}
		return ExitOK

	default:
		writeError(stderr, fmt.Sprintf("unknown command: %s", command))
		writeRootHelp(stderr)
		return ExitUsage
	}
}

func registerInputFlags(fs *flag.FlagSet, opts *cli.Options, defaultNoColor bool) {
	fs.BoolVar(&opts.NoColor, "no-color", defaultNoColor, "disable colored output")
	fs.StringVar(&opts.RootDir, "root-dir", "", "confine file reads to directory (os.Root)")
	fs.BoolVar(&opts.NoFollow, "no-follow", false, "refuse to follow symlinks on input files")
	fs.Int64Var(&opts.MaxFileBytes, "max-file-size", 0, "max SBOM input size in bytes (0 uses 64 MiB default)")
	fs.StringVar(&opts.Scope, "scope", string(graph.ScopeRuntime), "dependency scope: runtime, dev, build, all")
	fs.IntVar(&opts.MaxNodes, "max-nodes", 0, "max graph nodes (0 uses 250000 default)")
	fs.IntVar(&opts.MaxEdges, "max-edges", 0, "max graph edges (0 uses 1000000 default)")
}

func validateCommonOptions(opts *cli.Options) error {
	if opts.MaxFileBytes < 0 {
		return errors.New("--max-file-size must be >= 0")
	}
	if opts.MaxNodes < 0 || opts.MaxEdges < 0 {
		return errors.New("--max-nodes and --max-edges must be >= 0")
	}
	if _, err := graph.ParseScope(opts.Scope); err != nil {
		return err
	}
	return nil
}

func inputValueFlags() map[string]bool {
	return map[string]bool{
		"-root-dir":       true,
		"--root-dir":      true,
		"-max-file-size":  true,
		"--max-file-size": true,
		"-scope":          true,
		"--scope":         true,
		"-max-nodes":      true,
		"--max-nodes":     true,
		"-max-edges":      true,
		"--max-edges":     true,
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

// parseSingleFileAndFlags parses a single required <file> argument (allowing
// single "-" for stdin and flag-shaped filenames after "--") while permitting
// known flags either before or after <file>.
func parseSingleFileAndFlags(fs *flag.FlagSet, args []string, valueFlags map[string]bool) (string, error) {
	if err := fs.Parse(args); err != nil {
		return "", err
	}

	rest := fs.Args()
	if len(rest) == 0 {
		return "", errors.New("missing <file> argument")
	}

	consumed := len(args) - len(rest)
	afterDoubleDash := stoppedAtTerminator(args, consumed, valueFlags)

	file := rest[0]
	if !afterDoubleDash && file != "-" && strings.HasPrefix(file, "-") {
		return "", fmt.Errorf("invalid file argument %s (use -- before flag-shaped filenames)", file)
	}

	trailing := rest[1:]
	if len(trailing) == 0 {
		return file, nil
	}

	if afterDoubleDash {
		return "", fmt.Errorf("unexpected argument: %s", trailing[0])
	}

	if err := fs.Parse(trailing); err != nil {
		return "", err
	}
	if extra := fs.Args(); len(extra) > 0 {
		return "", fmt.Errorf("unexpected argument: %s", extra[0])
	}
	return file, nil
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
  version                       Print version, commit, and build date

Global Flags:
  --no-color                    Disable colored output (also respects NO_COLOR)
  -h, --help                    Show help

Input:
  Use '-' as <file> to read from stdin.
  Use '--' before filenames that begin with '-'.

Exit Codes:
  0  Success
  1  Runtime, parse, or analysis error (including unknown/ambiguous target)
  2  Invalid usage or flags
  3  Policy threshold failed (e.g. --fail-on-impact uses >= N)
  4  Configured resource limit or timeout exceeded
`)
}

func writeSBOMInfoHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  chainrisk sbom-info [options] <file>
  chainrisk inspect [options] <file>

Options:
  --scope=<scope>          Dependency scope: runtime, dev, build, all (default: runtime)
  --root-dir=<dir>         Confine input file reads to <dir> (relative path required)
  --no-follow              Refuse to follow symlinks on input files
  --max-file-size=<bytes>  Maximum input size in bytes (default: 67108864 / 64 MiB)
  --max-nodes=<N>          Maximum graph nodes (default: 250000)
  --max-edges=<N>          Maximum graph edges (default: 1000000)
  --no-color               Disable colored output (also respects NO_COLOR)
  -h, --help               Show help

Input:
  <file>        Path to SPDX JSON file, or '-' to read from stdin.
                Use '--' before filenames that begin with '-'.

Exit Codes:
  0  Success
  1  Runtime, parse, or analysis error
  2  Invalid usage or flags
  3  Policy threshold failed
  4  Configured resource limit or timeout exceeded
`)
}

func writeBlastHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  chainrisk blast [options] <file> --target=<dependency>
  chainrisk blast [options] --target <dependency> <file>

Options:
  --target=<dep>           Target dependency (SPDXID, PURL, name@version, or unique name; required once)
  --scope=<scope>          Dependency scope: runtime, dev, build, all (default: runtime)
  --max-depth=<N>          Maximum BFS traversal depth (0 unlimited)
  --timeout=<dur>          Traversal timeout, e.g. 5s (0 unlimited)
  --fail-on-impact=<N>     Exit 3 when total downstream impact >= N (excludes target)
  --root-dir=<dir>         Confine input file reads to <dir> (relative path required)
  --no-follow              Refuse to follow symlinks on input files
  --max-file-size=<bytes>  Maximum input size in bytes (default: 67108864 / 64 MiB)
  --max-nodes=<N>          Maximum graph nodes (default: 250000)
  --max-edges=<N>          Maximum graph edges (default: 1000000)
  --no-color               Disable colored output (also respects NO_COLOR)
  -h, --help               Show help

Input:
  <file>           Path to SPDX JSON file, or '-' to read from stdin.
                   Use '--' before filenames that begin with '-'.

Exit Codes:
  0  Success
  1  Runtime, parse, or analysis error (including unknown/ambiguous target)
  2  Invalid usage or flags
  3  Policy threshold failed (--fail-on-impact uses >= N)
  4  Configured resource limit or timeout exceeded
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
