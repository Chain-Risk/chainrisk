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
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunMetricsFormatsAndVulns(t *testing.T) {
	dir := t.TempDir()
	sbomPath := filepath.Join(dir, "app.cdx.json")
	sbomJSON := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"metadata": {"component": {"bom-ref": "web", "name": "shop-web", "version": "1.0.0", "purl": "pkg:npm/shop-web@1.0.0"}},
		"components": [
			{"bom-ref": "api", "name": "checkout-api", "version": "2.0.0", "purl": "pkg:npm/checkout-api@2.0.0"},
			{"bom-ref": "lodash", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"}
		],
		"dependencies": [
			{"ref": "web", "dependsOn": ["api"]},
			{"ref": "api", "dependsOn": ["lodash"]}
		]
	}`
	if err := os.WriteFile(sbomPath, []byte(sbomJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	vulnPath := filepath.Join(dir, "trivy.json")
	vulnJSON := `{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2021-23337","PkgName":"lodash","InstalledVersion":"4.17.20","Severity":"HIGH","PkgIdentifier":{"PURL":"pkg:npm/lodash@4.17.20"}}]}]}`
	if err := os.WriteFile(vulnPath, []byte(vulnJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Text output with --no-color should omit ANSI escape sequences.
	var textOut, stderr bytes.Buffer
	err := RunMetrics(sbomPath, nil, &textOut, &stderr, Options{
		NoColor:        true,
		VulnReportPath: vulnPath,
		Top:            3,
		Format:         "text",
	})
	if err != nil {
		t.Fatalf("RunMetrics text failed: %v", err)
	}
	if strings.Contains(textOut.String(), "\x1b[") {
		t.Fatalf("expected no ANSI codes with NoColor=true")
	}
	for _, want := range []string{"ChainRisk Developer Metrics & Insights", "SBOM QUALITY & HYGIENE", "ECOSYSTEM BREAKDOWN", "DEPTH DISTRIBUTION", "VULNERABILITY & RISK EXPOSURE", "DEVELOPER INSIGHTS"} {
		if !strings.Contains(textOut.String(), want) {
			t.Fatalf("missing section %q in output:\n%s", want, textOut.String())
		}
	}

	// JSON output should conform to schemaVersion v1.
	var jsonOut bytes.Buffer
	if err := RunMetrics(sbomPath, nil, &jsonOut, &stderr, Options{Format: "json", VulnReportPath: vulnPath}); err != nil {
		t.Fatalf("RunMetrics json failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(jsonOut.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if parsed["schemaVersion"] != "v1" || parsed["command"] != "metrics" {
		t.Fatalf("unexpected header: %+v", parsed)
	}

	// Markdown output.
	var mdOut bytes.Buffer
	if err := RunMetrics(sbomPath, nil, &mdOut, &stderr, Options{Format: "markdown", VulnReportPath: vulnPath}); err != nil {
		t.Fatalf("RunMetrics markdown failed: %v", err)
	}
	if !strings.Contains(mdOut.String(), "### ChainRisk Developer Metrics") {
		t.Fatalf("unexpected markdown:\n%s", mdOut.String())
	}

	// Blast --score with vuln report.
	var blastOut bytes.Buffer
	if err := RunBlast(sbomPath, "lodash", nil, &blastOut, &stderr, Options{Format: "text", Score: true, VulnReportPath: vulnPath, NoColor: true}); err != nil {
		t.Fatalf("RunBlast --score failed: %v", err)
	}
	if !strings.Contains(blastOut.String(), "Reachability Risk:") {
		t.Fatalf("expected Reachability Risk line in blast output:\n%s", blastOut.String())
	}
}
