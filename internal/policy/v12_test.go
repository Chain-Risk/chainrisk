/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package policy

import "testing"

func TestPolicyProfiles(t *testing.T) {
	strict, err := ParseBytes([]byte(`{"extends":"strict","failOnImpact":30}`))
	if err != nil {
		t.Fatalf("strict profile failed: %v", err)
	}
	if strict.FailOnImpact == nil || *strict.FailOnImpact != 30 {
		t.Fatalf("expected explicit override failOnImpact=30, got %v", strict.FailOnImpact)
	}
	if strict.FailOnCopyleft == nil || !*strict.FailOnCopyleft {
		t.Fatal("expected strict profile to enable failOnCopyleft")
	}
	if strict.MinPURLCoverage == nil || *strict.MinPURLCoverage != 95 {
		t.Fatalf("expected strict minPurlCoverage=95, got %v", strict.MinPURLCoverage)
	}

	balanced, err := ParseBytes([]byte(`{"extends":"balanced"}`))
	if err != nil || balanced.FailOnImpact == nil || *balanced.FailOnImpact != 50 {
		t.Fatalf("balanced profile failed: %v %+v", err, balanced)
	}

	audit, err := ParseBytes([]byte(`{"extends":"audit-only"}`))
	if err != nil || audit.Scope != "all" {
		t.Fatalf("audit-only profile failed: %v %+v", err, audit)
	}

	if _, err = ParseBytes([]byte(`{"extends":"unknown"}`)); err == nil {
		t.Fatal("expected error for unknown policy profile")
	}

	if _, err = ParseBytes([]byte(`{"scope":"bogus"}`)); err == nil {
		t.Fatal("expected error for invalid policy scope")
	}
}
