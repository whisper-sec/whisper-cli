// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build linux

package testenv

import (
	"archive/tar"
	"bytes"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// DialContainer gives a live test one short container that dials an address and exits, with no
// image pulled or assumed and no network but its own loopback (--network none), so neither
// runtime adds a bridge, a route or a firewall rule to the host. The image is imported from a
// tar that holds nothing but the host's top-level links into /usr; the container runs with the
// host's /usr mounted read-only, and its only process is the test binary itself: started as
// PID 1 with containerDialEnv set, the binary dials, exits, and never reaches a test.

// containerDialEnv names the address the test binary dials when it runs as the container's payload.
const containerDialEnv = "WHISPER_TESTENV_CONTAINER_DIAL"

// payloadPath is where the test binary is mounted inside the container.
const payloadPath = "/whisper-testenv-dial"

// init is the payload. It runs before any package's TestMain, so inside the container nothing
// of the suite starts: one TCP connect, then exit 0 once at least a second has passed since the
// start, so a /proc read of the process still finds it. It acts only as the first process of its
// own PID namespace, so a test binary that merely inherits the variable runs its tests as usual.
func init() {
	addr := os.Getenv(containerDialEnv)
	if addr == "" || os.Getpid() != 1 {
		return
	}
	start := time.Now()
	if c, err := net.DialTimeout("tcp", addr, 2*time.Second); err == nil {
		_ = c.Close()
	}
	time.Sleep(time.Second - time.Since(start))
	os.Exit(0)
}

// DialContainer is an image built from nothing on one container runtime, and what to append to
// that runtime's `run` so the container dials one address and exits.
type DialContainer struct {
	// Image is the content id the runtime's import returned; nothing is tagged, nothing pulled.
	Image string
	// RunArgs follow the caller's own `run` options: the network (none), no init, mounts, the
	// dial's environment, the image and its command.
	RunArgs []string
}

// NewDialContainer imports the image into the runtime at runtimePath, the absolute path the
// calling test resolved (os/exec, not sysexec: sysexec's own tests import this package) and returns how to run it
// so that it dials dest (host:port), which with no network is an address on the container's own
// loopback. The image is removed when the test ends, after the test's
// own deferred calls have removed the container. An error means the runtime could not import
// (no daemon, no permission); the caller decides whether that skips.
func NewDialContainer(t testing.TB, runtimePath, dest string) (DialContainer, error) {
	t.Helper()
	if !filepath.IsAbs(runtimePath) {
		t.Fatalf("NewDialContainer: runtime %q is not an absolute path; resolve it first", runtimePath)
	}
	self, err := os.Executable()
	if err != nil {
		return DialContainer{}, err
	}
	rootfs, mounts, err := hostUserlandLinks()
	if err != nil {
		return DialContainer{}, err
	}
	var stderr bytes.Buffer
	cmd := exec.Command(runtimePath, "import", "-")
	cmd.Stdin = bytes.NewReader(rootfs)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return DialContainer{}, errors.New(runtimePath + " import: " + err.Error() + ": " + strings.TrimSpace(stderr.String()))
	}
	// docker prints sha256:<id>, podman <id>; either way the last line of stdout, and both
	// runtimes accept it back as an image reference.
	lines := strings.Fields(strings.TrimSpace(string(out)))
	if len(lines) == 0 {
		return DialContainer{}, errors.New(runtimePath + " import printed no image id")
	}
	id := lines[len(lines)-1]
	t.Cleanup(func() { _ = exec.Command(runtimePath, "rmi", "-f", id).Run() })

	args := make([]string, 0, 2*len(mounts)+11)
	// --init=false: the payload must be PID 1 even where the runtime defaults to an init.
	args = append(args, "--network", "none", "--init=false")
	// --mount, not -v: a ':' in a path (the test binary's, say) cannot split the spec.
	for _, m := range mounts {
		args = append(args, "--mount", bindRO(m, m))
	}
	args = append(args, "--mount", bindRO(self, payloadPath), "-e", containerDialEnv+"="+dest, id, payloadPath)
	return DialContainer{Image: id, RunArgs: args}, nil
}

// bindRO is a read-only bind mount in the --mount syntax docker and podman share.
func bindRO(src, dst string) string { return "type=bind,src=" + src + ",dst=" + dst + ",ro" }

// hostUserlandLinks is the image's whole content: each top-level userland directory the host has,
// as the host has it. A link (bin -> usr/bin on a merged-/usr host) is copied as the same link;
// a real directory is created empty and returned as a mount, read-only from the host. /usr is
// always a mount. The test binary's interpreter and libraries resolve through them exactly as
// they do on the host, whatever the distribution.
func hostUserlandLinks() ([]byte, []string, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	var mounts []string
	for _, name := range []string{"usr", "bin", "sbin", "lib", "lib32", "lib64", "libx32"} {
		fi, err := os.Lstat("/" + name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink("/" + name)
			if err != nil {
				return nil, nil, err
			}
			err = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: name, Linkname: target, Mode: 0o777})
			if err != nil {
				return nil, nil, err
			}
		case fi.IsDir():
			if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: name + "/", Mode: 0o755}); err != nil {
				return nil, nil, err
			}
			mounts = append(mounts, "/"+name)
		}
	}
	if len(mounts) == 0 || mounts[0] != "/usr" {
		return nil, nil, errors.New("this host has no /usr directory to lend the container")
	}
	if err := tw.Close(); err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), mounts, nil
}
