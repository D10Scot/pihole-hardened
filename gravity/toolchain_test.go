package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// ftl returns the path of the just-built pihole-FTL. These tests prove the build step can do what later tests need, so a
// missing input fails them; they never skip.
func ftl(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("PIHOLE_FTL")
	if bin == "" {
		t.Fatal("PIHOLE_FTL is not set; it must name the built pihole-FTL")
	}
	return bin
}

func TestFTLSQLite(t *testing.T) {
	out, err := exec.Command(ftl(t), "sqlite3", "-ni", ":memory:", "select 1").CombinedOutput()
	if err != nil {
		t.Fatalf("FTL sqlite3: %v\n%s", err, out)
	}
	got := strings.TrimSpace(string(out))
	if got != "1" {
		t.Fatalf("FTL sqlite3 printed %q, want %q", got, "1")
	}
	t.Logf("FTL sqlite3 'select 1' printed %q", got)
}

// strace must be able to kill its child inside a build step. The static musl FTL prints through writev(2), not write(2),
// so both are traced and injected.
func TestStraceKillsChild(t *testing.T) {
	bin := ftl(t)
	strace, err := exec.LookPath("strace")
	if err != nil {
		t.Fatalf("strace is required: %v", err)
	}
	out, err := exec.Command(strace, "-f", "-e", "trace=write,writev", "-e", "inject=write,writev:signal=KILL:when=1",
		"-o", os.DevNull, bin, "version").CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("strace with an injected SIGKILL returned %v, want death by SIGKILL\n%s", err, out)
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("strace ended with %v, want death by SIGKILL\n%s", exit, out)
	}
	t.Logf("strace ended with %v", exit)
}
