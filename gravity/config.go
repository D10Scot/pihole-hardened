package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	ftlchild "github.com/D10Scot/pihole-hardened/gravity/internal/ftl"
)

// configTimeout bounds one read of FTL's configuration.
const configTimeout = 30 * time.Second

func (a *app) runner() ftlchild.Runner { return ftlchild.Runner{Binary: a.ftl, Environ: a.environ} }

// setting reads one value of FTL's configuration. On a volume without pihole.toml FTL answers with its defaults and
// ignores its environment, which the daemon will honour once it starts, so then the variable is read here.
func (a *app) setting(ctx context.Context, key string) (value string, fromEnvironment bool, err error) {
	variable := a.env("FTLCONF_" + strings.ReplaceAll(key, ".", "_"))
	if _, err := os.Stat(filepath.Join(a.dir, "pihole.toml")); errors.Is(err, fs.ErrNotExist) && variable != "" {
		return variable, true, nil
	}
	ctx, cancel := context.WithTimeout(ctx, configTimeout)
	defer cancel()
	value, err = a.runner().Config(ctx, key)
	return value, false, err
}

// firstUpstream is the first server of dns.upstreams, or "" if there is none. FTL prints the list as
// "[ a, b ]" and splits the environment variable at semicolons and newlines.
func (a *app) firstUpstream(ctx context.Context) (string, error) {
	value, fromEnvironment, err := a.setting(ctx, "dns.upstreams")
	if err != nil {
		return "", err
	}
	separators := ","
	if fromEnvironment {
		separators = ";\n"
	} else {
		value = strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
	}
	for _, server := range strings.FieldsFunc(value, func(r rune) bool { return strings.ContainsRune(separators, r) }) {
		if server = strings.TrimSpace(server); server != "" {
			return server, nil
		}
	}
	return "", nil
}

func (a *app) gravityDB() string { return filepath.Join(a.dir, "gravity.db") }

// recordedPath is where start leaves FTL's files.gravity for processes that do not see FTL's environment, the
// scheduler container above all.
func (a *app) recordedPath() string { return filepath.Join(a.dir, "gravity.path") }

// checkDatabasePath fails if FTL or this process is set to use a gravity database other than the one updated here.
func (a *app) checkDatabasePath(ctx context.Context) error {
	recorded, err := readSmall(a.recordedPath())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err == nil && recorded != a.gravityDB() {
		return unsupportedPath(recorded, a.gravityDB())
	}
	own, _, err := a.setting(ctx, "files.gravity")
	if err != nil {
		return err
	}
	if own != a.gravityDB() {
		return unsupportedPath(own, a.gravityDB())
	}
	return nil
}

// recordDatabasePath writes down files.gravity. A value that cannot be read leaves no record, not an old one.
func (a *app) recordDatabasePath(ctx context.Context) error {
	value, _, err := a.setting(ctx, "files.gravity")
	if err != nil || value == "" {
		return errors.Join(err, removeIfPresent(a.recordedPath()))
	}
	return writeSmall(a.recordedPath(), value)
}
