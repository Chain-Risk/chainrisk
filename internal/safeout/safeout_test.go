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
	"runtime"
	"testing"
)

func TestWriteFileAtomicAndModes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	if err := WriteFile(path, []byte(`{"ok":true}`), WriteOptions{}); err != nil {
		t.Fatalf("WriteFile default mode: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"ok":true}` {
		t.Fatalf("content = %q", string(data))
	}
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(path)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("perm = %#o, want 0600", perm)
		}
	}

	// Overwrite with 0644.
	if err = WriteFile(path, []byte(`v2`), WriteOptions{Perm: 0o644}); err != nil {
		t.Fatalf("WriteFile 0644: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(path)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if perm := info.Mode().Perm(); perm != 0o644 {
			t.Errorf("perm = %#o, want 0644", perm)
		}
	}

	// No temp files left behind.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("expected 1 file in dir, got %d", len(entries))
	}

	// Reject unsupported mode and directories.
	if err := WriteFile(path, []byte("x"), WriteOptions{Perm: 0o777}); err == nil {
		t.Error("expected error for mode 0777")
	}
	if err := WriteFile(dir, []byte("x"), WriteOptions{}); err == nil {
		t.Error("expected error when target is directory")
	}
}

func TestWriteFileRefusesSymlinkAndEscapes(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := WriteFile("sub/out.txt", []byte("inside"), WriteOptions{RootDir: root}); err != nil {
		t.Fatalf("valid RootDir write failed: %v", err)
	}
	if err := WriteFile("../escape.txt", []byte("no"), WriteOptions{RootDir: root}); err == nil {
		t.Error("expected error for .. traversal")
	}
	if err := WriteFile(filepath.Join(outside, "abs.txt"), []byte("no"), WriteOptions{RootDir: root}); err == nil {
		t.Error("expected error for absolute path with RootDir")
	}

	if runtime.GOOS != "windows" {
		target := filepath.Join(outside, "victim.txt")
		if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(root, "link.txt")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := WriteFile(link, []byte("overwrite"), WriteOptions{}); err == nil {
			t.Error("expected refusal to overwrite symlink")
		}
		if err := WriteFile("link.txt", []byte("overwrite"), WriteOptions{RootDir: root}); err == nil {
			t.Error("expected refusal to overwrite symlink in RootDir")
		}
		got, _ := os.ReadFile(target)
		if string(got) != "keep" {
			t.Errorf("symlink target was modified: %q", string(got))
		}

		// Symlink parent directory escaping RootDir.
		badParent := filepath.Join(root, "badparent")
		if err := os.Symlink(outside, badParent); err != nil {
			t.Fatal(err)
		}
		if err := WriteFile("badparent/out.txt", []byte("no"), WriteOptions{RootDir: root}); err == nil {
			t.Error("expected refusal for symlink parent escaping RootDir")
		}
	}
}
