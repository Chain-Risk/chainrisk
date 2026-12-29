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

func TestWriteFileRefusesSymlinkTargets(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	victim := filepath.Join(outside, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "out.txt")
	if err := os.Symlink(victim, link); err != nil {
		t.Skip("symlinks not supported")
	}

	if err := WriteFile(link, []byte("overwrite"), WriteOptions{}); err == nil {
		t.Fatal("expected symlink refusal without RootDir")
	}
	if err := WriteFile("out.txt", []byte("overwrite"), WriteOptions{RootDir: dir}); err == nil {
		t.Fatal("expected symlink refusal with RootDir")
	}
	if err := WriteFile("dot", []byte("x"), WriteOptions{RootDir: dir}); err != nil {
		t.Fatalf("unexpected error writing regular file inside RootDir: %v", err)
	}
	if err := WriteFile(".", []byte("x"), WriteOptions{RootDir: dir}); err == nil {
		t.Fatal("expected error writing '.' inside RootDir")
	}
	if err := WriteFile("..", []byte("x"), WriteOptions{RootDir: dir}); err == nil {
		t.Fatal("expected error writing '..' inside RootDir")
	}
}
