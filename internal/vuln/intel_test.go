/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package vuln

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadEPSSAndKEVOffline(t *testing.T) {
	dir := t.TempDir()

	epssCSV := filepath.Join(dir, "epss.csv")
	if err := os.WriteFile(epssCSV, []byte("#model_version:v2026\ncve,epss,percentile\nCVE-2021-23337,0.92,0.99\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	epss, err := LoadEPSSFile(epssCSV, 0)
	if err != nil || epss["CVE-2021-23337"] != 0.92 {
		t.Fatalf("LoadEPSSFile csv failed: %v %+v", err, epss)
	}

	epssJSON := filepath.Join(dir, "epss.json")
	if err := os.WriteFile(epssJSON, []byte(`{"data":[{"cve":"cve-2024-0001","epss":"0.75"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	epss2, err := LoadEPSSFile(epssJSON, 0)
	if err != nil || epss2["CVE-2024-0001"] != 0.75 {
		t.Fatalf("LoadEPSSFile json wrapped failed: %v %+v", err, epss2)
	}

	epssFlat := filepath.Join(dir, "epss-flat.json")
	if err := os.WriteFile(epssFlat, []byte(`{"CVE-2025-1111":0.4}`), 0o600); err != nil {
		t.Fatal(err)
	}
	epss3, err := LoadEPSSFile(epssFlat, 0)
	if err != nil || epss3["CVE-2025-1111"] != 0.4 {
		t.Fatalf("LoadEPSSFile json flat failed: %v %+v", err, epss3)
	}

	kevFile := filepath.Join(dir, "kev.json")
	if err := os.WriteFile(kevFile, []byte(`{"vulnerabilities":[{"cveID":"CVE-2021-23337"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	kev, err := LoadKEVFile(kevFile, 0)
	if err != nil || !kev["CVE-2021-23337"] {
		t.Fatalf("LoadKEVFile catalog failed: %v %+v", err, kev)
	}

	kevArr := filepath.Join(dir, "kev-arr.json")
	if err := os.WriteFile(kevArr, []byte(`["cve-2026-0001"]`), 0o600); err != nil {
		t.Fatal(err)
	}
	kev2, err := LoadKEVFile(kevArr, 0)
	if err != nil || !kev2["CVE-2026-0001"] {
		t.Fatalf("LoadKEVFile array failed: %v %+v", err, kev2)
	}

	intel := &Intel{EPSS: epss, KEV: kev}
	maxE, inK := intel.Lookup([]Finding{{ID: "CVE-2021-23337"}})
	if maxE != 0.92 || !inK {
		t.Fatalf("unexpected Intel.Lookup: epss=%.2f kev=%v", maxE, inK)
	}
	var nilIntel *Intel
	if e, k := nilIntel.Lookup([]Finding{{ID: "CVE-2021-23337"}}); e != 0 || k {
		t.Fatal("expected zero result from nil Intel")
	}
}
