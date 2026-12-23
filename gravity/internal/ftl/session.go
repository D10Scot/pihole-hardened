package ftl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

// Session is a long-lived sqlite3 child, fed over a pipe, so that one connection and its transaction can be held
// while other work is done.
type Session struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	lines  chan string
	exited chan struct{}
	stderr capture
	err    error // valid once exited is closed
}

// closeWait is how long a session may take to leave after its input ends.
const closeWait = 10 * time.Second

// StartSession opens db. The caller must Close the session on every path.
//
// It takes no context on purpose: what it holds must not be dropped by a cancellation halfway through a swap. The
// child ends when its input does, which also covers the death of this process.
func (r Runner) StartSession(db string) (*Session, error) {
	s := &Session{lines: make(chan string, 64), exited: make(chan struct{}), stderr: capture{limit: OutputLimit}}
	s.cmd = r.command(context.Background(), Command{Args: []string{"sqlite3", "-ni", db}})
	s.cmd.Stdout = &lineWriter{lines: s.lines}
	s.cmd.Stderr = &s.stderr
	stdin, err := s.cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("starting an SQLite session: %w", err)
	}
	s.stdin = stdin
	if err := s.cmd.Start(); err != nil {
		return nil, fmt.Errorf("starting an SQLite session: %w", err)
	}
	go func() {
		err := s.cmd.Wait()
		s.err = exitError(err, s.stderr.String())
		close(s.exited)
	}()
	return s, nil
}

// Send writes shell input. A dead child shows up in the next Expect, which has its error.
func (s *Session) Send(script string) {
	_, _ = io.WriteString(s.stdin, script)
}

// ErrSessionEnded is a session that left, without failing, before it printed what was waited for.
var ErrSessionEnded = errors.New("the SQLite session ended early")

// Expect waits for the child to print marker on a line of its own, for the child to die, or for ctx.
func (s *Session) Expect(ctx context.Context, marker string) error {
	for {
		select {
		case line := <-s.lines:
			if line == marker {
				return nil
			}
		case <-s.exited:
			// A dead child cannot hold anything, so a marker it printed before dying does not count.
			if s.err != nil {
				return s.err
			}
			return ErrSessionEnded
		case <-ctx.Done():
			return fmt.Errorf("waiting for the SQLite session: %w", ctx.Err())
		}
	}
}

// Close ends the input, which rolls back an open transaction, and kills the child if it does not leave.
func (s *Session) Close() {
	_ = s.stdin.Close()
	select {
	case <-s.exited:
	case <-time.After(closeWait):
		s.Kill()
	}
}

// Kill ends the child at once.
func (s *Session) Kill() {
	_ = killGroup(s.cmd)
	<-s.exited
}

// lineWriter turns output into lines. A full channel drops lines, so output can never stall the child.
type lineWriter struct {
	lines chan string
	part  strings.Builder
}

func (w *lineWriter) Write(p []byte) (int, error) {
	for _, b := range p {
		switch {
		case b == '\n':
			select {
			case w.lines <- w.part.String():
			default:
			}
			w.part.Reset()
		case w.part.Len() < lineLimit:
			w.part.WriteByte(b)
		}
	}
	return len(p), nil
}
