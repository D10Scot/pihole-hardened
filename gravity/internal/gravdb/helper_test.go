package gravdb

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/D10Scot/pihole-hardened/gravity/internal/ftl"
)

// helper is the body of a separate process.
func helper(mode, dir string) {
	// strace counts injection points per thread, so the file operations of a run stay on one.
	runtime.LockOSThread()
	d, err := New(Config{Dir: dir, FTL: ftl.Runner{Binary: ftlBinary}, SQL: os.DirFS(sqlDir)})
	if err != nil {
		fail(err.Error())
	}
	switch mode {
	case "run":
		if _, _, err := update(d, listContent); err != nil {
			fail(err.Error())
		}
	case "create":
		lock, err := d.Lock()
		if err != nil {
			fail(err.Error())
		}
		if _, err := d.Create(bg, lock); err != nil {
			fail(err.Error())
		}
	case "orphan":
		lock, err := d.Lock()
		if err != nil {
			fail(err.Error())
		}
		// A statement that never ends, started exactly as the updater starts its children.
		_, err = d.run(bg, lock, ftl.Command{Args: []string{"sqlite3", "-ni", ":memory:",
			"WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c) SELECT count(*) FROM c;"}})
		fail(fmt.Sprint("the endless child returned: ", err))
	}
	os.Exit(0)
}

// actAsFTL lets this binary stand in for pihole-FTL, for parser failures that the real one cannot be made to show.
// The listed file's content says how to fail.
func actAsFTL() bool {
	if len(os.Args) != 4 || !strings.HasSuffix(os.Args[1], "gravity") || os.Args[2] != "checkList" {
		return false
	}
	content, _ := os.ReadFile(os.Args[3])
	switch strings.TrimSpace(string(content)) {
	case "crash":
		fmt.Println("  Parsed 1 exact domains and 0 ABP-style domains (blocking, ignored 0 non-domain entries)")
		_ = syscall.Kill(os.Getpid(), syscall.SIGSEGV)
		time.Sleep(time.Second)
	case "hang":
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		<-ctx.Done()
	case "silent":
	}
	os.Exit(0)
	return true
}
