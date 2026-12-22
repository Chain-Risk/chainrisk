/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/
package cli

import (
	"fmt"
	"io"

	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sanitize"
)

// RunBlast parses an SBOM file (or stdin when file is "-") and prints the
// blast radius for target to stdout.
func RunBlast(file string, target string, stdin io.Reader, stdout, stderr io.Writer, opts Options) error {
	_ = stderr
	result, err := loadSBOM(file, stdin, opts)
	if err != nil {
		return wrapParseErr(file, err)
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
