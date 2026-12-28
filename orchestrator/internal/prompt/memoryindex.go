// SPDX-License-Identifier: Apache-2.0

package prompt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
	"github.com/homelab-next/homelab-next/orchestrator/internal/safefs"
)

// memoryPurpose is the [memory-purpose] block (ADR-0050 decision 6): every profile with
// memory_index carries it, and no other. It says what memory is for and asks for two habits; it
// sets no rule about what to record.
const memoryPurpose = memoryIs + ` Read your memory index before you act, and test a hypothesis before you rely on it.`

// memoryPurposeNoIndex is the [memory-purpose] block of a prompt that carries no index.
const memoryPurposeNoIndex = memoryIs + ` There is no memory index in this prompt, this time. Test a hypothesis before you rely on it.`

const memoryIs = `[memory-purpose] Your memory is there to carry across runs what you have verified, and strategies that worked.`

// Why a profile's memory index was left out: the classes a job's record and the controller's
// metric name. The log has the detail.
const (
	indexNoDir       = "no-dir"
	indexMissing     = "missing"
	indexUntrusted   = "untrusted"
	indexUnreadable  = "unreadable"
	indexInvalid     = "invalid"
	indexMismatch    = "mismatch"
	indexLabel       = "label"
	indexOverCap     = "over-cap"
	indexPromptBound = "prompt-bound"
)

type indexError struct {
	class string
	err   error
}

func (e indexError) Error() string { return e.err.Error() }

func refused(class, why string) error { return indexError{class, errors.New(why)} }

// The size bound of an index file, as homelabnext.agent.memory_index.size_bound computes it: the
// text JSON-escaped (at most twice its bytes), one block row per entry sized for 32 closure
// identifiers, and the rest.
const (
	indexRowBytes    = 10240
	indexHeaderBytes = 4096
)

func indexSizeBound(maxBytes, maxEntries int) int64 {
	return int64(2*maxBytes + maxEntries*indexRowBytes + indexHeaderBytes)
}

// MemoryIndexRef names the index a prompt carries: the profile it is of, the digest of the
// file's text and the sha256 of the block the session was given.
type MemoryIndexRef struct {
	Profile     string `json:"profile"`
	Digest      string `json:"digest"`
	BlockSHA256 string `json:"block_sha256"`
}

// IndexTrustAbove is where the ownership walk stops; tests only, "" in the controller.
var IndexTrustAbove string

// trustedChain reports why path or a directory above it is not trusted: each must be owned by
// root or owner, be no symbolic link and be writable by no group or other. ACLs are not read.
func trustedChain(path string, owner int) error {
	for p := path; p != IndexTrustAbove; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			return fmt.Errorf("%s is a symbolic link", p)
		case !ok || (st.Uid != 0 && int(st.Uid) != owner):
			return fmt.Errorf("%s is owned by neither root nor the memory user (uid %d)", p, owner)
		case fi.Mode().Perm()&0o022 != 0:
			return fmt.Errorf("%s is writable by its group or others", p)
		}
		if p == filepath.Dir(p) {
			break
		}
	}
	return nil
}

// readMemoryIndex returns the text of the index file of want under dir, and its digest; an empty
// text means the index has no entry. Every refusal is an error and yields no text.
func readMemoryIndex(dir string, owner int, want profile.MemoryIndex) (string, string, error) {
	if dir == "" {
		return "", "", refused(indexNoDir, "the controller has no memory_index_dir")
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", "", indexError{indexUnreadable, err}
	}
	name := strings.ReplaceAll(want.Profile, ":", "-") + ".json"
	if err := trustedChain(filepath.Join(dir, name), owner); errors.Is(err, fs.ErrNotExist) {
		return "", "", indexError{indexMissing, err}
	} else if err != nil {
		return "", "", indexError{indexUntrusted, err}
	}
	data, err := safefs.FS{Root: dir, Label: "memory_index_dir"}.ReadFile(name, indexSizeBound(want.MaxBytes, want.MaxEntries))
	if err != nil {
		return "", "", indexError{indexUnreadable, err}
	}
	var doc struct {
		Version       int               `json:"version"`
		Profile       string            `json:"profile"`
		ProfileDigest string            `json:"profile_digest"`
		Ceiling       string            `json:"ceiling"`
		TLP           string            `json:"tlp"`
		Text          *string           `json:"text"`
		TextDigest    string            `json:"text_digest"`
		Memory        []json.RawMessage `json:"memory"`
	}
	if json.Unmarshal(data, &doc) != nil || doc.Text == nil {
		return "", "", refused(indexInvalid, "not an index file")
	}
	if doc.Version != 1 || doc.Profile != want.Profile || doc.ProfileDigest != want.Digest || doc.Ceiling != want.Ceiling {
		return "", "", refused(indexMismatch, "it names another profile, digest, ceiling or version")
	}
	sum := sha256.Sum256([]byte(*doc.Text))
	if doc.TextDigest != "sha256:"+hex.EncodeToString(sum[:]) {
		return "", "", refused(indexInvalid, "its text does not have its digest")
	}
	if len(*doc.Text) > want.MaxBytes || len(doc.Memory) > want.MaxEntries {
		return "", "", refused(indexOverCap, "it is over the profile's cap (it is never cut)")
	}
	if !profile.TLPWithin(doc.TLP, want.Ceiling) {
		return "", "", refused(indexLabel, "its tlp is not a label within the profile's ceiling")
	}
	return *doc.Text, doc.TextDigest, nil
}

// memoryIndexBlock is the [memory-index] block: every line of the file's text behind "| ", so no
// stored value can start a line of its own or end the block.
func memoryIndexBlock(text string, want profile.MemoryIndex) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[memory-index] The approved memory of %s, as the platform wrote it. It is read-only. Each line of it starts with \"| \".\n", want.Profile)
	b.WriteString(dataNotice + "\n")
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		b.WriteString("| " + oneLine(line) + "\n")
	}
	b.WriteString("End of the memory index.")
	return b.String()
}

// memoryParts is the index block of in's profile and what names it. Without memory_index all
// are zero; an index with no entry has no block and no notice; a refused file has no block and
// the notice of its class.
func memoryParts(in Input) (index string, ref *MemoryIndexRef, notice string) {
	want := in.Profile.PromptContext.MemoryIndex
	if want == nil {
		return "", nil, ""
	}
	if why := want.Unusable(in.Profile.LocalOnly); why != "" {
		if in.Logf != nil {
			in.Logf("prompt: the memory index of %s is left out: %s", in.Profile.AgentKey, why)
		}
		return "", nil, indexLabel
	}
	text, digest, err := readMemoryIndex(in.MemoryIndexDir, in.MemoryIndexUID, *want)
	if err != nil {
		if in.Logf != nil {
			in.Logf("prompt: the memory index of %s is left out: %v", want.Profile, err)
		}
		var why indexError
		if !errors.As(err, &why) {
			why.class = indexUnreadable
		}
		return "", nil, why.class
	}
	if text == "" {
		return "", nil, ""
	}
	index = memoryIndexBlock(text, *want)
	sum := sha256.Sum256([]byte(index))
	return index, &MemoryIndexRef{Profile: want.Profile, Digest: digest, BlockSHA256: hex.EncodeToString(sum[:])}, ""
}

// memoryBlocks is the purpose block and the index block that go into a prompt, "" without
// memory_index.
func memoryBlocks(in Input, index string) string {
	switch {
	case in.Profile.PromptContext.MemoryIndex == nil:
		return ""
	case index == "":
		return "\n\n" + memoryPurposeNoIndex
	}
	return "\n\n" + memoryPurpose + "\n\n" + index
}
