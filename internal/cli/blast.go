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

	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sanitize"
	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

// RunBlast parses an SBOM file and prints the blast radius for target to stdout.
// Stdin ("-") is reserved for Phase 2.
func RunBlast(file string, target string, stdin io.Reader, stdout, stderr io.Writer, opts Options) error {
	_ = stdin
	_ = stderr
	if file == "-" {
		return errors.New("reading SBOM from stdin ('-') is not supported yet")
	}

	result, err := sbom.ParseSBOM(file)
	if err != nil {
		return fmt.Errorf("failed to parse SBOM %s: %s", sanitize.Terminal(file), sanitize.Terminal(err.Error()))
	}

	g := graph.BuildGraph(result)
	affected := g.BlastRadius(target)

	WriteHeader(stdout, "BLAST RADIUS", "🚨", opts)

	_, _ = fmt.Fprintln(stdout, "🎯 Target: ", sanitize.Terminal(target))
	_, _ = fmt.Fprintln(stdout)

	WriteSection(stdout, "Affected Components:", "📦", opts)
	for _, node := range affected {
		_, _ = fmt.Fprintln(stdout, "  •", sanitize.Terminal(node))
	}

	_, _ = fmt.Fprintln(stdout)
	_, _ = fmt.Fprintf(stdout, "⚡ Total Impact: %d components\n", len(affected))

	return nil
}
