//go:build !unix

package prevent

import "errors"

func mkfifo(string) error { return errors.New("not supported") }
