// Package ftl runs pihole-FTL children: SQL through its sqlite3 shell and lists through its parser.
//
// Every child gets an allow-listed environment, its own process group, the run's lock descriptor and bounded output.
package ftl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// Runner starts pihole-FTL. The zero value of every field but Binary is usable.
type Runner struct {
	Binary string
	// TmpDir becomes SQLITE_TMPDIR. It has to be on the database volume: /tmp is too small to index a large list.
	TmpDir string
	// Lock is inherited by every child, so a child that outlives this process still holds the run lock.
	Lock *os.File
	// Environ is the environment the allow list is applied to. Nil means os.Environ().
	Environ []string
}

// Command is one child.
type Command struct {
	Args  []string
	Stdin string
	// PassConfig hands FTLCONF_* to the child. Only a read of FTL's configuration may set it.
	PassConfig bool
	// MaxStdout bounds what is kept of the output. Zero means OutputLimit.
	MaxStdout int
	// Tail keeps the end of the output, not its start: checkList prints its summary after every rejected line.
	Tail bool
}

// Result is what was kept of a child's output. It is raw: pass it through Sanitize before printing it.
type Result struct {
	Stdout    string
	Stderr    string
	Truncated bool
}

// ExitError is a child that ran and did not succeed.
type ExitError struct {
	// Code is the exit status, or -1 if a signal ended the child.
	Code   int
	State  string
	Stderr string
	Kind   ErrorKind
}

func (e *ExitError) Error() string {
	msg := strings.TrimSpace(Sanitize(e.Stderr))
	if first, _, ok := strings.Cut(msg, "\n"); ok {
		msg = first
	}
	if msg == "" {
		return "pihole-FTL: " + e.State
	}
	return fmt.Sprintf("pihole-FTL: %s: %s", e.State, msg)
}

// killWait is how long Wait may linger on a pipe that a process outside the child's group still holds.
const killWait = 5 * time.Second

// Run runs one child to its end. All of its output is read, however much there is. Cancelling ctx kills the child's
// whole process group.
func (r Runner) Run(ctx context.Context, c Command) (Result, error) {
	limit := c.MaxStdout
	if limit == 0 {
		limit = OutputLimit
	}
	stdout := &capture{limit: limit, tail: c.Tail}
	stderr := &capture{limit: OutputLimit}

	cmd := r.command(ctx, c)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if c.Stdin != "" {
		cmd.Stdin = strings.NewReader(c.Stdin)
	}
	err := cmd.Run()

	res := Result{Stdout: stdout.String(), Stderr: stderr.String(), Truncated: stdout.truncated}
	if ctxErr := ctx.Err(); ctxErr != nil && err != nil {
		return res, fmt.Errorf("pihole-FTL was stopped: %w", ctxErr)
	}
	return res, exitError(err, res.Stderr)
}

// Config reads one value of FTL's configuration, the only child that sees FTLCONF_*.
func (r Runner) Config(ctx context.Context, key string) (string, error) {
	res, err := r.Run(ctx, Command{Args: []string{"--config", "-q", key}, PassConfig: true})
	return strings.TrimSpace(res.Stdout), err
}

func (r Runner) command(ctx context.Context, c Command) *exec.Cmd {
	cmd := exec.CommandContext(ctx, r.Binary, c.Args...)
	cmd.Env = r.env(c.PassConfig)
	// No Pdeathsig: an orphan finishes its statement while it keeps the lock, which is safer than dying mid-write.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return killGroup(cmd) }
	cmd.WaitDelay = killWait
	if r.Lock != nil {
		cmd.ExtraFiles = []*os.File{r.Lock}
	}
	return cmd
}

func killGroup(cmd *exec.Cmd) error {
	err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}

// env builds the child's environment from an allow list.
func (r Runner) env(passConfig bool) []string {
	parent := r.Environ
	if parent == nil {
		parent = os.Environ()
	}
	env := []string{}
	for _, kv := range parent {
		name, _, _ := strings.Cut(kv, "=")
		switch {
		case name == "HOME" || name == "LANG" || name == "LC_ALL" || name == "TZ":
			env = append(env, kv)
		case passConfig && strings.HasPrefix(name, "FTLCONF_"):
			env = append(env, kv)
		}
	}
	if r.TmpDir != "" {
		env = append(env, "SQLITE_TMPDIR="+r.TmpDir)
	}
	return env
}

func exitError(err error, stderr string) error {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		if err != nil {
			return fmt.Errorf("running pihole-FTL: %w", err)
		}
		return nil
	}
	e := &ExitError{Code: exit.ExitCode(), State: exit.String(), Stderr: stderr}
	// A killed child's messages say nothing about the database.
	if e.Code > 0 {
		e.Kind = Classify(stderr)
	}
	return e
}
