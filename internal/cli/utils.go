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
	"os"

	"github.com/Chain-Risk/chainrisk/internal/sanitize"
	"github.com/Chain-Risk/chainrisk/internal/sbom"
)

// Options controls CLI input/output behavior.
type Options struct {
	NoColor      bool
	RootDir      string
	NoFollow     bool
	MaxFileBytes int64
}

func (o Options) parseOptions() sbom.ParseOptions {
	po := sbom.DefaultParseOptions()
	po.RootDir = o.RootDir
	po.NoFollow = o.NoFollow
	if o.MaxFileBytes > 0 {
		po.MaxFileBytes = o.MaxFileBytes
	}
	return po
}

func loadSBOM(file string, stdin io.Reader, opts Options) (*sbom.SBOM, error) {
	po := opts.parseOptions()
	if file == "-" {
		return sbom.ParseSBOMReader(stdin, po)
	}
	return sbom.ParseSBOMFile(file, po)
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
	_ = opts // Color styling is currently unused; reserved for future styled output.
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
	_ = opts // Color styling is currently unused; reserved for future styled output.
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
