//go:build unix

/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package sbom

import (
	"os"
	"syscall"
)

func openFileRead(path string, noFollow bool, root *os.Root) (*os.File, error) {
	flags := os.O_RDONLY
	if noFollow {
		flags |= syscall.O_NOFOLLOW
	}
	if root != nil {
		return root.OpenFile(path, flags, 0)
	}
	return os.OpenFile(path, flags, 0) //nolint:gosec // G304: caller-supplied SBOM input path; O_NOFOLLOW is enforced when requested
}
