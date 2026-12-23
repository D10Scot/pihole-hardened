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
type Cache struct{ dir string }

// Open uses dir, creating it if needed.
func Open(dir string) (*Cache, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	return &Cache{dir: dir}, nil
}

type metadata struct {
	AddressSHA256 string `json:"address_sha256"`
	ETag          string `json:"etag,omitempty"`
	LastModified  string `json:"last_modified,omitempty"`
	ContentSHA256 string `json:"content_sha256"`
}

// Entry is a verified copy.
type Entry struct {
	Path   string
	SHA256 string
	// Imported is set for a file left behind by upstream's script.
	Imported     bool
	etag         string
	lastModified string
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
	return Entry{Path: c.contentPath(id), SHA256: h, etag: m.ETag, lastModified: m.LastModified}, true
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
// files for that id. A crash part-way leaves hashes that do not match, which
// Load treats as no copy.
func (c *Cache) Store(id int64, address, tempPath, etag, lastModified string) error {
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
	data, err := json.Marshal(metadata{AddressSHA256: sum(address), ETag: etag, LastModified: lastModified, ContentSHA256: h})
	if err != nil {
		return err
	}
	if len(data) > maxMeta {
		return errors.New("cache: validators too long")
	}
	if err := f.Chmod(contentMode); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, c.contentPath(id)); err != nil {
		return err
	}
	if err := c.writeAtomic(id, c.metaPath(id), data); err != nil {
		return err
	}
	if err := c.syncDir(); err != nil {
		return err
	}
	return c.remove(func(name string) bool {
		m := upstreamFile.FindStringSubmatch(name)
		return m != nil && m[1] == strconv.FormatInt(id, 10)
	})
}

func (c *Cache) writeAtomic(id int64, path string, data []byte) (err error) {
	f, err := c.NewTemp(id)
	if err != nil {
		return err
	}
	defer func() {
		f.Close()
		if err != nil {
			os.Remove(f.Name())
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Chmod(contentMode); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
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
		if err := os.Remove(filepath.Join(c.dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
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
