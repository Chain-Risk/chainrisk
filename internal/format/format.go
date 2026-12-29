/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package format

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// SchemaVersion versions all JSON outputs emitted by chainrisk.
const SchemaVersion = "v1"

// Format identifies a CLI output format.
type Format string

const (
	FormatText     Format = "text"
	FormatJSON     Format = "json"
	FormatSARIF    Format = "sarif"
	FormatMermaid  Format = "mermaid"
	FormatMarkdown Format = "markdown"
	FormatDOT      Format = "dot"
)

// ParseFormat validates and parses an output format flag value.
func ParseFormat(s string) (Format, error) {
	switch Format(s) {
	case "", FormatText:
		return FormatText, nil
	case FormatJSON:
		return FormatJSON, nil
	case FormatSARIF:
		return FormatSARIF, nil
	case FormatMermaid:
		return FormatMermaid, nil
	case FormatMarkdown:
		return FormatMarkdown, nil
	case FormatDOT:
		return FormatDOT, nil
	default:
		return "", fmt.Errorf("invalid format %q (allowed: text, json, sarif, mermaid, markdown, dot)", s)
	}
}

// MarshalJSON deterministic encodes v as indented UTF-8 JSON without HTML-escaping
// or pre-sanitizing raw data strings.
func MarshalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
