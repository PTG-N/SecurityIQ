package main

import (
	"io"
	"os"
)

// isTerminal reports whether w is an interactive terminal (a character
// device). Anything else — a file, a pipe, a test buffer — is not.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
