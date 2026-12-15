// Package nymv2 verifies experimental Longfellow v2 nym_auth 0.7
// presentations. It uses the same pins and Rust catalogue as the Wasm wallet.
package nymv2

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

const (
	prefix         = "urn:circuits:sha256:"
	Compact        = prefix + "b2cf49f1575fdee4abb06eb03434cd88cb8651f6ad867aaa6a1f815e5b0b9189"
	Item           = prefix + "f6a51c4645deec9a7bb732bd73ea5424557aaf9b6efd34cec5c0f1b61b7801ae"
	CompactAge     = prefix + "ef7ae2c57e7ef77de1ad0d40ce9187ccaf16dc350999bcfc256ed29a3aaf7968"
	ItemAge        = prefix + "17e4c05a89aa516a6979fc51ed55763499dce8ad35b99cb5083d201ca642e570"
	CompactBackend = "longfellow-libzk-v2-compact-experimental"
	ItemBackend    = "longfellow-libzk-v2-experimental"
)

// Circuit identifies the complete compressed archive containing both LFC3 entries.
type Circuit struct {
	System, Backend, File, SHA256 string
	Size                          int
	AgeOnly                       bool
}

// Lookup resolves a built-in identifier. External files can never add a system.
func Lookup(system string) (Circuit, bool) {
	c := Circuit{System: system}
	switch system {
	case Compact:
		c.Backend, c.File, c.Size = CompactBackend, "nym_auth_mdoc_v07.lfa2.zst", 66796
	case Item:
		c.Backend, c.File, c.Size = ItemBackend, "nym_auth_mdoc_v07_item.lfa2.zst", 79801
	case CompactAge:
		c.Backend, c.File, c.Size, c.AgeOnly = CompactBackend, "nym_auth_mdoc_v07_age.lfa2.zst", 64202, true
	case ItemAge:
		c.Backend, c.File, c.Size, c.AgeOnly = ItemBackend, "nym_auth_mdoc_v07_item_age.lfa2.zst", 74861, true
	default:
		return Circuit{}, false
	}
	c.SHA256 = system[len(prefix):]
	return c, true
}

// Loader is called with a local descriptor only. It never sees a presentation.
type Loader func(context.Context, Circuit) ([]byte, error)

// Directory reads sidecars with a strict size bound.
func Directory(path string) Loader {
	return func(_ context.Context, c Circuit) ([]byte, error) {
		file, err := os.Open(filepath.Join(path, c.File))
		if err != nil {
			return nil, err
		}
		defer file.Close()
		return io.ReadAll(io.LimitReader(file, int64(c.Size)+1))
	}
}

var (
	ErrUnavailable = errors.New("nymv2: rebuild with CGO_ENABLED=1 and -tags nymv2")
	ErrCircuit     = errors.New("nymv2: circuit unavailable or pin mismatch")
)

// Verifier caches only checked archives. Its zero value is unusable.
type Verifier struct {
	load     Loader
	archives sync.Map
}

// New uses the optional nymv2bundle build when load is nil.
func New(load Loader) (*Verifier, error) {
	if !Available() {
		return nil, ErrUnavailable
	}
	if load == nil {
		load = bundled
	}
	if load == nil {
		return nil, fmt.Errorf("%w: pass a loader or build with nymv2bundle", ErrCircuit)
	}
	return &Verifier{load: load}, nil
}

// Preload resolves and pins a system before advertising it.
func (v *Verifier) Preload(ctx context.Context, systemID string) error {
	_, err := v.archive(ctx, systemID)
	return err
}

func (v *Verifier) archive(ctx context.Context, id string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if v == nil || v.load == nil {
		return nil, ErrUnavailable
	}
	c, ok := Lookup(id)
	if !ok {
		return nil, ErrCircuit
	}
	if b, ok := v.archives.Load(id); ok {
		return b.([]byte), nil
	}
	data, err := v.load(ctx, c)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCircuit, err)
	}
	if len(data) != c.Size {
		return nil, ErrCircuit
	}
	copyOfData := append([]byte(nil), data...)
	sum := sha256.Sum256(copyOfData)
	if hex.EncodeToString(sum[:]) != c.SHA256 {
		return nil, ErrCircuit
	}
	actual, _ := v.archives.LoadOrStore(id, copyOfData)
	return actual.([]byte), nil
}

// NewBundled opens the four profiles embedded by the nymv2bundle build tag.
// Use New(Directory(path)) or New(loader) for externally managed archives.
func NewBundled() (*Verifier, error) {
	return New(nil)
}
