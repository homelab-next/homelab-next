// SPDX-License-Identifier: Apache-2.0

package promptegress

// Holding a refused prompt and honouring an operator's release of it (ADR-0061 decision 9), in the
// form homelabnext.prompt_release fixes, so its commands read and release what the gateway holds:
// <hold_dir>/<sha256> (the refused document, 0600), <release_dir>/<sha256>.json (the operator's),
// <hold_dir>/spent/<release_id> (made before the one use).

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"syscall"
)

const (
	holdMaxBytes    = 10_000_000
	releaseMaxBytes = 4096
	spentDir        = "spent"
	droppedFile     = "dropped"
	tmpPrefix       = ".tmp-"
)

var (
	digestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	idRE     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	byRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,63}$`)
)

// Release is one operator's release of one digest.
type Release struct {
	ID   string
	By   string
	sha  string
	root string
}

// Releases says whether these settings can honour a release at all.
func (s *Settings) Releases() bool {
	return s.HoldDir != "" && s.ReleaseDir != "" && len(s.OperatorUIDs) > 0
}

func readRegular(path string, limit int64) ([]byte, fs.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, nil, errors.New("not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, nil, errors.New("unreadable or larger than allowed")
	}
	return data, info, nil
}

// Find is the release of exactly this digest, if a file there counts: owned by an operator, not
// writable by group or others, naming this digest. ignored is why a file there does not count (a
// word, never its content); both are empty when there is none. It does not use the release.
func (s *Settings) Find(sha string) (r *Release, ignored string) {
	if !s.Releases() || !digestRE.MatchString(sha) {
		return nil, ""
	}
	path := filepath.Join(s.ReleaseDir, sha+".json")
	st, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, ""
	case err != nil:
		return nil, "unreadable"
	case !st.Mode().IsRegular():
		return nil, "not-a-file"
	}
	data, info, err := readRegular(path, releaseMaxBytes)
	if err != nil {
		return nil, "unreadable"
	}
	sys, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !slices.Contains(s.OperatorUIDs, int(sys.Uid)) {
		return nil, "owner"
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, "writable"
	}
	var f struct {
		ID   *string `json:"release_id"`
		SHA  *string `json:"sha256"`
		By   *string `json:"by"`
		Made *string `json:"made"`
	}
	if json.Unmarshal(data, &f) != nil || f.ID == nil || f.SHA == nil || f.By == nil || f.Made == nil ||
		*f.SHA != sha || !idRE.MatchString(*f.ID) || !byRE.MatchString(*f.By) {
		return nil, "content"
	}
	if _, err := os.Lstat(filepath.Join(s.HoldDir, spentDir, *f.ID)); err == nil {
		return nil, "spent"
	}
	return &Release{ID: *f.ID, By: *f.By, sha: sha, root: s.HoldDir}, ""
}

// Spend marks a release used. True only for the one call that made the marker.
func (r *Release) Spend() bool {
	dir := filepath.Join(r.root, spentDir)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return false
	}
	return create(filepath.Join(dir, r.ID), nil) == nil
}

// create writes a new 0600 file; an existing name (a link too) is an error.
func create(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	err = f.Chmod(0o600)
	if err == nil {
		_, err = f.Write(data)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path) // half a file is never left behind
	}
	return err
}

// put makes root/name hold data whole or not at all.
func put(root, name string, data []byte) error {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	tmp := filepath.Join(root, tmpPrefix+hex.EncodeToString(b[:]))
	if err := create(tmp, data); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(root, name)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// Hold keeps a refused prompt for an operator. True when it is held. It never changes a verdict;
// the folder is the site's to create.
func (s *Settings) Hold(document []byte, classes []string) bool {
	if s.HoldDir == "" || len(document) > holdMaxBytes {
		return false
	}
	sum := sha256.Sum256(document)
	name := hex.EncodeToString(sum[:])
	lock, err := os.Open(s.HoldDir)
	if err != nil {
		return false
	}
	defer lock.Close()
	// one holder at a time, the Python guard's lock; the kernel frees a killed process's
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX) != nil {
		return false
	}
	// nobody else is writing now: a temporary file here was left by a killed process
	left, _ := filepath.Glob(filepath.Join(s.HoldDir, tmpPrefix+"*"))
	for _, p := range left {
		_ = os.Remove(p)
	}
	if put(s.HoldDir, name, document) != nil {
		return false
	}
	if trim(s.HoldDir, s.HoldMaxItems, name) != nil {
		_ = os.Remove(filepath.Join(s.HoldDir, name)) // the bound could not be kept
		return false
	}
	// the class names are only for the list; the prompt is held without them
	if meta, err := json.Marshal(map[string][]string{"classes": classes}); err == nil {
		_ = put(s.HoldDir, name+".meta", meta)
	}
	return true
}

// trim drops the oldest held prompts past max (never keep) and counts them.
func trim(dir string, max int, keep string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	type item struct {
		at   int64
		name string
	}
	var others []item
	for _, e := range entries {
		if n := e.Name(); n != keep && digestRE.MatchString(n) {
			if info, err := e.Info(); err == nil {
				others = append(others, item{info.ModTime().UnixNano(), n})
			}
		}
	}
	slices.SortFunc(others, func(a, b item) int {
		if a.at != b.at {
			if a.at < b.at {
				return -1
			}
			return 1
		}
		if a.name < b.name {
			return -1
		}
		return 1
	})
	removed := 0
	for _, o := range others[:min(len(others), atLeastZero(len(others)+1-max))] {
		if err := os.Remove(filepath.Join(dir, o.name)); err == nil {
			removed++
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := os.Remove(filepath.Join(dir, o.name+".meta")); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if removed == 0 {
		return nil
	}
	if data, _, err := readRegular(filepath.Join(dir, droppedFile), 32); err == nil {
		if n, err := strconv.Atoi(string(data)); err == nil && n > 0 {
			removed += n
		}
	}
	return put(dir, droppedFile, []byte(strconv.Itoa(removed)))
}

func atLeastZero(n int) int {
	if n < 0 {
		return 0
	}
	return n
}
