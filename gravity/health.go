package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// health is what the scheduler leaves for scheduler-health. It names the process that wrote it, so that a file left by
// an earlier start of the container is not believed: the PID is the same every time, its start time is not.
type health struct {
	Boot        string `json:"boot"`
	PID         int    `json:"pid"`
	PIDStart    string `json:"pid_start"`
	Started     int64  `json:"started"`
	LastSuccess int64  `json:"last_success,omitempty"`
}

func (a *app) healthPath() string { return filepath.Join(a.stateDir, "pihole-scheduler.json") }

func bootID() (string, error) {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b)), err
}

// processStart is field 22 of /proc/<pid>/stat: when the process started, in ticks since boot.
func processStart(pid int) (string, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", err
	}
	// The second field is the program's name, which may hold spaces; the fields after it are counted from its ")".
	fields := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	if len(fields) < 20 {
		return "", errors.New("unexpected process status")
	}
	return fields[19], nil
}

func (a *app) newHealth(lastSuccess time.Time) health {
	h := health{PID: os.Getpid(), Started: a.clock.Now().Unix()}
	// Left empty on failure, which never matches.
	h.Boot, _ = bootID()
	h.PIDStart, _ = processStart(h.PID)
	if !lastSuccess.IsZero() {
		h.LastSuccess = lastSuccess.Unix()
	}
	return h
}

func (a *app) saveHealth(h health) error {
	b, err := json.Marshal(h)
	if err != nil {
		return err
	}
	return writeSmall(a.healthPath(), string(b))
}

// check says why the scheduler that wrote h is healthy, or why not.
func (a *app) checkHealth() (string, error) {
	content, err := readSmall(a.healthPath())
	if err != nil {
		return "", fmt.Errorf("no scheduler state: %w", err)
	}
	var h health
	if err := json.Unmarshal([]byte(content), &h); err != nil {
		return "", fmt.Errorf("unreadable scheduler state: %w", err)
	}
	boot, bootErr := bootID()
	start, startErr := processStart(h.PID)
	if bootErr != nil || startErr != nil || boot != h.Boot || start != h.PIDStart {
		return "", errors.New("the scheduler that wrote the state is not running")
	}
	// A time in the future is from a clock that was wrong, and would count for as long as it stays ahead.
	within := func(at int64, limit time.Duration) bool {
		age := a.clock.Now().Sub(time.Unix(at, 0))
		return age >= 0 && age < limit
	}
	if h.LastSuccess > 0 && within(h.LastSuccess, healthySuccess) {
		return "last successful update " + time.Unix(h.LastSuccess, 0).UTC().Format(time.RFC3339), nil
	}
	if within(h.Started, healthyStart) {
		return "started less than an hour ago", nil
	}
	return "", errors.New("no successful update in 8 days")
}

func (a *app) health() int {
	why, err := a.checkHealth()
	if err != nil {
		a.out.Line("unhealthy: %v", err)
		return 1
	}
	a.out.Line("healthy: %s", why)
	return 0
}
