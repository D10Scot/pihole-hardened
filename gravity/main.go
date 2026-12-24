// Command pihole is the part of Pi-hole's pihole command that this image has: the gravity update, a start command for
// the container and an optional scheduler. The update is a Go port of gravity.sh.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/D10Scot/pihole-hardened/gravity/internal/fetch"
	"github.com/D10Scot/pihole-hardened/gravity/internal/run"
)

// app is where things are and how long they may take. Only tests use other values than production's.
type app struct {
	// dir holds gravity.db and everything beside it.
	dir string
	// ftl is the full path of pihole-FTL, and self the path that starts this program again.
	ftl, self string
	// stateDir is a tmpfs for the scheduler's state.
	stateDir string
	sql      fs.FS
	stdout   io.Writer
	out      *run.Printer
	environ  []string
	policy   fetch.Policy
	clock    clock
	timing   timing
	// uid is the user the program runs as.
	uid func() int
}

type timing struct {
	// The time budgets of one run, by who started it: the button, or the scheduler and first run.
	buttonRun, buttonDownloads, backgroundRun, backgroundDownloads time.Duration
	// The limit for one list's download, and the parser's for one check of it.
	buttonList, backgroundList, check time.Duration
	// prepareWait is how long start waits for prepare, and lockWait how long prepare waits for the lock.
	prepareWait, lockWait time.Duration
	// stopWait is how long a shutdown waits for work to stop.
	stopWait time.Duration
}

func production() *app {
	sql, err := fs.Sub(sqlFiles, "sql")
	if err != nil {
		panic(err) // the directory name is a constant
	}
	return &app{
		dir:      "/etc/pihole",
		ftl:      "/usr/bin/pihole-FTL",
		self:     "/proc/self/exe",
		stateDir: "/tmp",
		sql:      sql,
		stdout:   os.Stdout,
		out:      run.NewPrinter(os.Stdout),
		environ:  os.Environ(),
		policy:   fetch.ProductionPolicy(fetch.InterfaceAddrs),
		clock:    systemClock{},
		uid:      os.Geteuid,
		timing: timing{
			buttonRun: 10 * time.Minute, buttonDownloads: 8 * time.Minute,
			backgroundRun: 30 * time.Minute, backgroundDownloads: 25 * time.Minute,
			buttonList: 2 * time.Minute, backgroundList: 5 * time.Minute, check: time.Minute,
			prepareWait: 60 * time.Second, lockWait: 5 * time.Second,
			stopWait: 5 * time.Second,
		},
	}
}

func main() {
	os.Exit(production().main(os.Args[1:]))
}

// main runs one command and returns the exit status.
func (a *app) main(args []string) (code int) {
	command := ""
	if len(args) > 0 {
		command = args[0]
	}
	if command == "start" {
		// Whatever follows the image's name arrives here. It does not reach FTL.
		if len(args) > 1 {
			a.out.Line("  [i] The arguments after the image name are ignored: %s", strings.Join(args[1:], " "))
		}
		return a.start()
	}
	defer a.recovered(&code)
	if command == "scheduler-health" && len(args) == 1 {
		return a.health()
	}
	update := a.updateCommand(args)
	if update == nil {
		a.out.Line("  [✗] 'pihole %s' is not supported by this image", strings.Join(strings.Fields(strings.Join(args, " ")), " "))
		return 1
	}
	// These write into the volume, which the FTL process can write too: a link planted there would lead root anywhere.
	if a.uid() == 0 {
		a.out.Line("  [✗] Refusing to update the gravity database as root: run this as UID 65532, the image's user")
		return 1
	}
	return update()
}

// updateCommand is the command that args name among those that write the database, or nil.
func (a *app) updateCommand(args []string) func() int {
	command := ""
	if len(args) > 0 {
		command = args[0]
	}
	switch {
	case command == "-g" || command == "updateGravity":
		if force, ok := forceFlag(args[1:]); ok {
			return func() int { return a.button(force) }
		}
	case len(args) == 1 && command == "scheduler":
		return a.scheduler
	case len(args) == 1 && command == "prepare":
		return a.prepare
	case len(args) == 1 && command == "first-run":
		return a.firstRun
	}
	return nil
}

// recovered turns a panic into one line and a failure.
func (a *app) recovered(code *int) {
	if r := recover(); r != nil {
		a.out.Line("  [✗] Internal error: %v", r)
		*code = 1
	}
}

func forceFlag(flags []string) (force, ok bool) {
	for _, f := range flags {
		if f != "-f" && f != "--force" {
			return false, false
		}
		force = true
	}
	return force, true
}

// button is `pihole -g`, which FTL runs for the web page's button.
func (a *app) button(force bool) int {
	// FTL starts this with SIGTERM ignored and Go undoes that. A run that is cut short is safe but wasted.
	signal.Ignore(syscall.SIGTERM)
	ignoreBrokenPipe()
	_, err := a.update(context.Background(), updateOptions{
		force: force, run: a.timing.buttonRun, downloads: a.timing.buttonDownloads, list: a.timing.buttonList,
	})
	if err != nil {
		return 1
	}
	return 0
}

// ignoreBrokenPipe lets a run finish when whoever reads its output is gone. Catching the signal, unlike ignoring it,
// leaves it at its default in the children.
func ignoreBrokenPipe() {
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
}

func (a *app) env(name string) string {
	for _, kv := range a.environ {
		if k, v, ok := strings.Cut(kv, "="); ok && k == name {
			return v
		}
	}
	return ""
}

var errUnsupportedPath = errors.New("unsupported gravity database path")

func unsupportedPath(value, want string) error {
	return fmt.Errorf("%w: files.gravity is %q, this image supports only %s", errUnsupportedPath, value, want)
}
