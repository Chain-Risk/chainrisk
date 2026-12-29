/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package policy

import (
	"testing"
	"time"
)

func TestParseAndActiveWaivers(t *testing.T) {
	cfg, err := ParseBytes([]byte(`{
		"scope": "runtime",
		"failOnImpact": 10,
		"minPurlCoverage": 80,
		"ignore": [
			{"key": "pkg:npm/active", "reason": "core lib", "expires": "2099-01-01"},
			{"key": "pkg:npm/expired", "reason": "old", "expires": "2020-01-01"}
		]
	}`))
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}
	active, warnings := cfg.ActiveWaivers(time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC))
	if _, ok := active["pkg:npm/active"]; !ok {
		t.Errorf("expected active waiver to be present")
	}
	if _, ok := active["pkg:npm/expired"]; ok {
		t.Errorf("expected expired waiver to be excluded")
	}
	if len(warnings) != 1 {
		t.Errorf("expected 1 expiry warning, got %v", warnings)
	}
	if _, err := ParseBytes([]byte(`{"unknownField": true}`)); err == nil {
		t.Errorf("expected unknown field error")
	}
}
