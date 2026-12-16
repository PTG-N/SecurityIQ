package helper

import (
	"fmt"
	"io"
	"os"
)

// Run is `securityiq-agent assist-helper`: one session on stdin and stdout
// with this platform's UI. It takes no arguments; everything it shows comes
// from the service over the pipe.
func Run(in io.Reader, out io.Writer) int {
	ui, err := NewPlatformUI()
	if err != nil {
		fmt.Fprintln(os.Stderr, "assist-helper:", err)
		return ExitUnsupported
	}
	return Serve(in, out, ui)
}
