// Package cache keeps the last good copy of each list in listsCache.
package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

const (
	// maxContent matches the downloader's unpacked limit.
	maxContent  = 128 << 20
	maxMeta     = 8 << 10
	unfinished  = ".unfinished"
	contentMode = 0o640
)

// ErrNoCopy means there is no usable copy of the list.
var ErrNoCopy = errors.New("no usable cached copy of this list")

var errID = errors.New("cache: list id out of range")

// Cache is one listsCache directory. Callers hold the gravity lock, so there is
// only ever one writer.
type Cache struct {
	dir string
	// Replaced by tests to make a step fail.
	sync   func(*os.File) error
	unlink func(string) error
}

// Open uses dir, creating it if needed.
func Open(dir string) (*Cache, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	return &Cache{dir: dir, sync: (*os.File).Sync, unlink: os.Remove}, nil
}

type metadata struct {
	AddressSHA256 string `json:"address_sha256"`
	ETag          string `json:"etag,omitempty"`
	LastModified  string `json:"last_modified,omitempty"`
	ContentSHA256 string `json:"content_sha256"`
	// Names is how many names the parser accepted from the content. It is read leniently: a damaged one must not
	// lose the copy.
	Names json.RawMessage `json:"names,omitempty"`
}

// counted reads a recorded name count. ok is false if there is none that can be true.
func counted(raw json.RawMessage) (names int, ok bool) {
	if json.Unmarshal(raw, &names) != nil || names < 0 || string(raw) == "null" {
		return 0, false
	}
	return names, true
}

// Entry is a verified copy.
type Entry struct {
	Path   string
	SHA256 string
	// Imported is set for a file left behind by upstream's script.
	Imported     bool
	etag         string
	lastModified string
	// Names is how many names the parser accepted when the copy was stored, if Counted.
	Names   int
	Counted bool
}

// Validators returns what a conditional request should send. Forcing an update
// sends nothing, while the copy itself stays usable as a fallback.
func (e Entry) Validators(force bool) (etag, lastModified string) {
	if force {
		return "", ""
	}
	return e.etag, e.lastModified
}

func checkID(id int64) error {
	if id < 1 || id > math.MaxInt32 {
		return errID
	}
	return nil
}

func (c *Cache) contentPath(id int64) string {
	return filepath.Join(c.dir, "list."+strconv.FormatInt(id, 10)+".domains")
}

func (c *Cache) metaPath(id int64) string {
	return filepath.Join(c.dir, "list."+strconv.FormatInt(id, 10)+".json")
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// openRegular refuses symbolic links and anything that is not a regular file.
// O_NONBLOCK keeps a FIFO from hanging the open.
func openRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, ErrNoCopy
	}
	return f, nil
}

func hashFile(f *os.File) (string, error) {
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxContent+1))
	if err != nil {
		return "", err
	}
	if n > maxContent {
		return "", ErrNoCopy
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hashPath(path string) (string, error) {
	f, err := openRegular(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return hashFile(f)
}

// Load returns the copy of list id, provided it was made for this address and
// is intact. Upstream's file for the same host is the fallback. Every way of
// not having a copy is ErrNoCopy.
func (c *Cache) Load(id int64, address string) (Entry, error) {
	if err := checkID(id); err != nil {
		return Entry{}, err
	}
	if e, ok := c.loadOwn(id, address); ok {
		return e, nil
	}
	name, ok := upstreamName(id, address)
	if !ok {
		return Entry{}, ErrNoCopy
	}
	// Many lists share one host, so after a settings import this can be another
	// list's copy. Accepted: the alternative loses blocking on migration.
	path := filepath.Join(c.dir, name)
	h, err := hashPath(path)
	if err != nil {
		return Entry{}, ErrNoCopy
	}
	return Entry{Path: path, SHA256: h, Imported: true}, nil
}

func (c *Cache) loadOwn(id int64, address string) (Entry, bool) {
	f, err := openRegular(c.metaPath(id))
	if err != nil {
		return Entry{}, false
	}
	defer f.Close()
	var m metadata
	if json.NewDecoder(io.LimitReader(f, maxMeta)).Decode(&m) != nil {
		return Entry{}, false
	}
	// Ids are reused after a settings import, so the address must match too.
	if m.AddressSHA256 != sum(address) {
		return Entry{}, false
	}
	h, err := hashPath(c.contentPath(id))
	if err != nil || h != m.ContentSHA256 {
		return Entry{}, false
	}
	e := Entry{Path: c.contentPath(id), SHA256: h, etag: m.ETag, lastModified: m.LastModified}
	e.Names, e.Counted = counted(m.Names)
	return e, true
}

// NewTemp creates the file a download is written to. The caller closes it and
// either stores it or removes it.
func (c *Cache) NewTemp(id int64) (*os.File, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	return os.CreateTemp(c.dir, "list."+strconv.FormatInt(id, 10)+".*"+unfinished)
}

// Store makes the file at tempPath the copy of list id and removes upstream's
// files for that id. Both files are on disk before either is renamed, which
// leaves the two renames as the only window in which a crash gives hashes that
// do not match; Load treats that as no copy.
func (c *Cache) Store(id int64, address, tempPath, etag, lastModified string, names int) error {
	if err := checkID(id); err != nil {
		return err
	}
	f, err := openRegular(tempPath)
	if err != nil {
		return err
	}
	defer f.Close()
	h, err := hashFile(f)
	if err != nil {
		return err
	}
	data, err := json.Marshal(metadata{AddressSHA256: sum(address), ETag: etag, LastModified: lastModified,
		ContentSHA256: h, Names: json.RawMessage(strconv.Itoa(names))})
	if err != nil {
		return err
	}
	if len(data) > maxMeta {
		return errors.New("cache: validators too long")
	}
	if err := f.Chmod(contentMode); err != nil {
		return err
	}
	if err := c.sync(f); err != nil {
		return err
	}
	meta, err := c.writeTemp(id, data)
	if err != nil {
		return err
	}
	// Does nothing once the file has been renamed.
	defer os.Remove(meta)
	if err := os.Rename(tempPath, c.contentPath(id)); err != nil {
		return err
	}
	if err := os.Rename(meta, c.metaPath(id)); err != nil {
		return err
	}
	if err := c.syncDir(); err != nil {
		return err
	}
	// The new copy is in place and preferred, so a leftover of upstream's is
	// not worth failing the list for. The next Store tries again.
	_ = c.remove(func(name string) bool {
		m := upstreamFile.FindStringSubmatch(name)
		return m != nil && m[1] == strconv.FormatInt(id, 10)
	})
	return nil
}

// writeTemp puts data on disk under an unfinished name and returns it.
func (c *Cache) writeTemp(id int64, data []byte) (name string, err error) {
	f, err := c.NewTemp(id)
	if err != nil {
		return "", err
	}
	defer func() {
		f.Close()
		if err != nil {
			os.Remove(f.Name())
		}
	}()
	if _, err = f.Write(data); err != nil {
		return "", err
	}
	if err = f.Chmod(contentMode); err != nil {
		return "", err
	}
	if err = c.sync(f); err != nil {
		return "", err
	}
	return f.Name(), nil
}

func (c *Cache) syncDir() error {
	d, err := os.Open(c.dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

var (
	ownFile      = regexp.MustCompile(`^list\.([0-9]+)\.(domains|json)$`)
	upstreamFile = regexp.MustCompile(`^list\.([0-9]+)\.([A-Za-z0-9.-]+)\.domains(\.etag|\.sha1)?$`)
	tempFile     = regexp.MustCompile(`^list\.[0-9]+\.[0-9]+\.unfinished$`)
)

// remove deletes the non-directories in the cache whose names are doomed.
func (c *Cache) remove(doomed func(name string) bool) error {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		if e.IsDir() || !doomed(e.Name()) {
			continue
		}
		if err := c.unlink(filepath.Join(c.dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// RemoveUnfinished deletes downloads that were never stored.
func (c *Cache) RemoveUnfinished() error {
	return c.remove(tempFile.MatchString)
}

// Prune deletes unfinished files and the files of lists that are not in
// enabled, which maps id to address. An upstream file that could still be
// imported for an enabled list is kept. Unrecognised names are never touched.
func (c *Cache) Prune(enabled map[int64]string) error {
	keep := map[string]bool{}
	for id, address := range enabled {
		keep[filepath.Base(c.contentPath(id))] = true
		keep[filepath.Base(c.metaPath(id))] = true
		if name, ok := upstreamName(id, address); ok {
			keep[name], keep[name+".etag"], keep[name+".sha1"] = true, true, true
		}
	}
	return c.remove(func(name string) bool {
		if tempFile.MatchString(name) {
			return true
		}
		return !keep[name] && (ownFile.MatchString(name) || upstreamFile.MatchString(name))
	})
}

var (
	schemePrefix   = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://`)
	userinfoPrefix = regexp.MustCompile(`^[^/?#@]*@`)
	safeHost       = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)
)

// upstreamHost is the awk program of gravity_DownloadBlocklists, which names
// upstream's cache files.
func upstreamHost(address string) string {
	s := schemePrefix.ReplaceAllString(address, "")
	s = userinfoPrefix.ReplaceAllString(s, "")
	if i := strings.IndexAny(s, "/:?#"); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return "local"
	}
	return s
}

// upstreamName is false when the host could not safely be part of a file name.
func upstreamName(id int64, address string) (string, bool) {
	host := upstreamHost(address)
	if len(host) > 200 || !safeHost.MatchString(host) {
		return "", false
	}
	return "list." + strconv.FormatInt(id, 10) + "." + host + ".domains", true
}
