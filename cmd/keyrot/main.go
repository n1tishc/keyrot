// Command keyrot automates the SSH key lifecycle for SFTP endpoints:
// inventory -> audit -> zero-downtime rotation -> verification -> reporting.
package main

import (
	"errors"
	"fmt"
	"os"
)

// exitError lets a command choose its process exit code (e.g. 2 = policy violations).
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func main() {
	err := newRootCmd().Execute()
	if err == nil {
		return
	}
	var ee *exitError
	if errors.As(err, &ee) {
		if ee.err != nil && ee.err.Error() != "" {
			fmt.Fprintln(os.Stderr, "keyrot:", ee.err)
		}
		os.Exit(ee.code)
	}
	fmt.Fprintln(os.Stderr, "keyrot:", err)
	os.Exit(1)
}
