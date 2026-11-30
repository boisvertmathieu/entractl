//go:build !linux

package output

import "os"

// TermWidth returns 0 on platforms without ioctl support; COLUMNS is used instead.
func TermWidth(f *os.File) int { return 0 }
