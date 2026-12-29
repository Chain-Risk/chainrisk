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
	"testing"
)

func TestWriteFileEdgeCases(t *testing.T) {
	dir := t.TempDir()

	if err := WriteFile("", []byte("x"), WriteOptions{}); err == nil {
		t.Fatal("expected error for empty path")
	}
	if err := WriteFile(filepath.Join(dir, "a.txt"), []byte("x"), WriteOptions{Perm: 0o777}); err == nil {
		t.Fatal("expected error for unsupported file mode")
	}

	// Valid 0644 write and overwrite of regular file.
	out := filepath.Join(dir, "report.txt")
	if err := WriteFile(out, []byte("first"), WriteOptions{Perm: 0o644}); err != nil {
		t.Fatalf("WriteFile 0644 failed: %v", err)
	}
	if err := WriteFile(out, []byte("second"), WriteOptions{Perm: 0o644}); err != nil {
		t.Fatalf("overwrite failed: %v", err)
	}
	got, err := os.ReadFile(out)
	if err != nil || string(got) != "second" {
		t.Fatalf("unexpected content: %q err=%v", got, err)
	}

	// Refuse overwriting directory (non-regular).
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(sub, []byte("x"), WriteOptions{}); err == nil {
		t.Fatal("expected error overwriting directory")
	}

	// RootDir validation: abs path, escape path, missing root, valid nested write, symlink parent.
	if err := WriteFile(out, []byte("x"), WriteOptions{RootDir: dir}); err == nil {
		t.Fatal("expected error for absolute path with RootDir")
	}
	if err := WriteFile("../escape.txt", []byte("x"), WriteOptions{RootDir: dir}); err == nil {
		t.Fatal("expected error for escaping relative path")
	}
	if err := WriteFile("a.txt", []byte("x"), WriteOptions{RootDir: filepath.Join(dir, "missing")}); err == nil {
		t.Fatal("expected error for missing RootDir")
	}
	if err := WriteFile("sub/nested.txt", []byte("ok"), WriteOptions{RootDir: dir}); err != nil {
		t.Fatalf("valid nested RootDir write failed: %v", err)
	}
	if err := WriteFile("sub", []byte("x"), WriteOptions{RootDir: dir}); err == nil {
		t.Fatal("expected error overwriting directory inside RootDir")
	}
	outside := t.TempDir()
	linkDir := filepath.Join(dir, "linkdir")
	if err := os.Symlink(outside, linkDir); err == nil {
		if err := WriteFile("linkdir/pwn.txt", []byte("x"), WriteOptions{RootDir: dir}); err == nil {
			t.Fatal("expected error writing through symlink parent dir")
		}
	}
}
