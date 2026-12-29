/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package sbom

import "testing"

func TestParseCycloneDXServicesAndExamples(t *testing.T) {
	doc, err := ParseDocumentFile("../../examples/base.cdx.json", DefaultParseOptions())
	if err != nil {
		t.Fatalf("parse examples/base.cdx.json failed: %v", err)
	}
	foundSvc := false
	for _, p := range doc.Packages {
		if p.SPDXID == "payment-gateway" && p.Group == "acme" {
			foundSvc = true
		}
	}
	if !foundSvc {
		t.Fatalf("expected CycloneDX service acme/payment-gateway in Packages: %+v", doc.Packages)
	}
}
