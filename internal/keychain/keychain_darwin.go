// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build darwin

package keychain

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/whisper-sec/whisper-cli/internal/sysexec"
)

func platformRunner() Runner { return runSecurity }

// runSecurity runs /usr/bin/security by its absolute path, through sysexec like every other
// tool whisper shells out to. stderr is kept for the error and never holds the key: `-w`
// prints the password on stdout, and the add command arrives on stdin.
func runSecurity(ctx context.Context, stdin string, args ...string) ([]byte, int, error) {
	c := sysexec.CommandContext(ctx, "/usr/bin/security", args...)
	if stdin != "" {
		c.Stdin = strings.NewReader(stdin)
	}
	var stderr bytes.Buffer
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return out, ee.ExitCode(), fmt.Errorf("%w %s", err, strings.TrimSpace(stderr.String()))
		}
		return out, -1, err
	}
	return out, 0, nil
}
