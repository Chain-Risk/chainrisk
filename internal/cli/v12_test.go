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
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFleetAndV12Features(t *testing.T) {
	dir := t.TempDir()
	svc1 := filepath.Join(dir, "svc-a.cdx.json")
	svc2 := filepath.Join(dir, "svc-b.cdx.json")
	sbomA := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"bom-ref":"a","name":"svc-a","version":"1.0.0"}},"components":[{"bom-ref":"l","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20","licenses":[{"expression":"GPL-3.0-only"}]}],"dependencies":[{"ref":"a","dependsOn":["l"]}]}`
	sbomB := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"bom-ref":"b","name":"svc-b","version":"1.0.0"}},"components":[{"bom-ref":"l","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21","licenses":[{"expression":"MIT"}]}],"dependencies":[{"ref":"b","dependsOn":["l"]}]}`
	if err := os.WriteFile(svc1, []byte(sbomA), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(svc2, []byte(sbomB), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if err := RunFleet([]string{dir}, &out, &errBuf, Options{NoColor: true, Format: "text"}); err != nil {
		t.Fatalf("RunFleet text failed: %v", err)
	}
	if !strings.Contains(out.String(), "CHAINRISK FLEET EXPOSURE") || !strings.Contains(out.String(), "pkg:npm/lodash") || !strings.Contains(out.String(), "2/2 svcs") {
		t.Fatalf("unexpected fleet output:\n%s", out.String())
	}

	out.Reset()
	if err := RunFleet([]string{svc1, svc2}, &out, &errBuf, Options{Format: "json"}); err != nil {
		t.Fatalf("RunFleet json failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("invalid fleet json: %v", err)
	}
	if doc["schemaVersion"] != "v1" || doc["command"] != "fleet" {
		t.Fatalf("unexpected fleet envelope: %+v", doc)
	}

	out.Reset()
	if err := RunFleet([]string{dir}, &out, &errBuf, Options{Format: "markdown"}); err != nil {
		t.Fatalf("RunFleet markdown failed: %v", err)
	}
	if !strings.Contains(out.String(), "### ChainRisk Fleet Exposure") {
		t.Fatalf("unexpected fleet markdown:\n%s", out.String())
	}

	// --fail-on-copyleft triggers ErrPolicyFailed on svc-a.
	out.Reset()
	err := RunMetrics(svc1, nil, &out, &errBuf, Options{NoColor: true, FailOnCopyleft: true})
	if !errors.Is(err, ErrPolicyFailed) {
		t.Fatalf("expected ErrPolicyFailed for copyleft, got %v", err)
	}
	if !strings.Contains(out.String(), "LICENSE BREAKDOWN") {
		t.Fatalf("expected LICENSE BREAKDOWN section:\n%s", out.String())
	}

	// Blast with offline EPSS + KEV.
	vulnPath := filepath.Join(dir, "trivy.json")
	epssPath := filepath.Join(dir, "epss.csv")
	kevPath := filepath.Join(dir, "kev.json")
	_ = os.WriteFile(vulnPath, []byte(`{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2021-23337","PkgName":"lodash","InstalledVersion":"4.17.20","Severity":"HIGH","PkgIdentifier":{"PURL":"pkg:npm/lodash@4.17.20"}}]}]}`), 0o600)
	_ = os.WriteFile(epssPath, []byte("cve,epss,percentile\nCVE-2021-23337,0.92,0.99\n"), 0o600)
	_ = os.WriteFile(kevPath, []byte(`{"vulnerabilities":[{"cveID":"CVE-2021-23337"}]}`), 0o600)
	out.Reset()
	if err := RunBlast(svc1, "lodash", nil, &out, &errBuf, Options{
		NoColor:        true,
		Score:          true,
		VulnReportPath: vulnPath,
		EPSSPath:       epssPath,
		KEVPath:        kevPath,
	}); err != nil {
		t.Fatalf("RunBlast with EPSS/KEV failed: %v", err)
	}
	if !strings.Contains(out.String(), "epss=0.920") || !strings.Contains(out.String(), "CISA KEV") {
		t.Fatalf("expected EPSS & KEV details in output:\n%s", out.String())
	}
}

func TestVulnImpactWaivers(t *testing.T) {
	dir := t.TempDir()
	sbomPath := filepath.Join(dir, "app.cdx.json")
	sbomJSON := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"bom-ref":"app","name":"app","version":"1.0.0"}},"components":[{"bom-ref":"lib-lodash","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}],"dependencies":[{"ref":"app","dependsOn":["lib-lodash"]}]}`
	vulnPath := filepath.Join(dir, "trivy.json")
	vulnJSON := `{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2021-23337","PkgName":"lodash","InstalledVersion":"4.17.20","Severity":"HIGH","PkgIdentifier":{"PURL":"pkg:npm/lodash@4.17.20"}}]}]}`
	if err := os.WriteFile(sbomPath, []byte(sbomJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vulnPath, []byte(vulnJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Without waiver, both blast and chokepoints fail with ErrPolicyFailed.
	var out, errBuf bytes.Buffer
	baseOpts := Options{
		NoColor:             true,
		VulnReportPath:      vulnPath,
		HasFailOnVulnImpact: true,
		FailOnVulnImpact:    1,
	}
	if err := RunBlast(sbomPath, "lodash", nil, &out, &errBuf, baseOpts); !errors.Is(err, ErrPolicyFailed) {
		t.Fatalf("expected ErrPolicyFailed for unwaived blast, got %v", err)
	}
	out.Reset()
	if err := RunChokepoints(sbomPath, nil, &out, &errBuf, baseOpts); !errors.Is(err, ErrPolicyFailed) {
		t.Fatalf("expected ErrPolicyFailed for unwaived chokepoints, got %v", err)
	}

	// Waiving by either canonical package key or raw SPDXID/bom-ref suppresses both.
	for _, waiverKey := range []string{"pkg:npm/lodash", "lib-lodash"} {
		t.Run("waive_"+waiverKey, func(t *testing.T) {
			policyPath := filepath.Join(dir, "policy.json")
			if err := os.WriteFile(policyPath, []byte(`{"ignore":[{"key":"`+waiverKey+`","reason":"triaged"}]}`), 0o600); err != nil {
				t.Fatal(err)
			}
			opts := baseOpts
			opts.PolicyPath = policyPath
			out.Reset()
			if err := RunBlast(sbomPath, "lodash", nil, &out, &errBuf, opts); err != nil {
				t.Fatalf("expected waived blast to pass for %q, got %v", waiverKey, err)
			}
			out.Reset()
			if err := RunChokepoints(sbomPath, nil, &out, &errBuf, opts); err != nil {
				t.Fatalf("expected waived chokepoints to pass for %q, got %v", waiverKey, err)
			}
		})
	}
}
