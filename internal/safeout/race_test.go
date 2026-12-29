/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package safeout

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// TestWriteFileSymlinkRace verifies that concurrent writes against a path
// repeatedly swapped with a symlink never overwrite the symlink target.
func TestWriteFileSymlinkRace(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	victim := filepath.Join(outside, "victim.txt")
	if err := os.WriteFile(victim, []byte("DO_NOT_OVERWRITE"), 0o600); err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(dir, "report.json")
	done := make(chan struct{})
	var wg sync.WaitGroup

	// Writer goroutine inside os.Root confinement.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 60; i++ {
			_ = WriteFile("report.json", []byte(`{"ok":true}`), WriteOptions{RootDir: dir})
		}
		close(done)
	}()

	// Concurrent attacker swapping report.json with a symlink to victim.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
				_ = os.Remove(target)
				_ = os.Symlink(victim, target)
			}
		}
	}()

	wg.Wait()

	got, err := os.ReadFile(victim)
	if err != nil {
		t.Fatalf("failed reading victim: %v", err)
	}
	if string(got) != "DO_NOT_OVERWRITE" {
		t.Fatalf("symlink target was overwritten! got %q", string(got))
	}
}
