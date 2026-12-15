package nymv2_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/nymauth/verifier"
	"github.com/sirosfoundation/siros-vc/pkg/nymv2"
)

type fixture struct {
	Query, Metadata, Token                                  json.RawMessage
	Issuer, Thumbprint                                      []byte
	ClientID, Nonce, ResponseURI, Origin, System, Pseudonym string
	Now                                                     int64
}

func load(t *testing.T, name string) fixture {
	t.Helper()
	var f fixture
	d := os.Getenv("NYMV2_FIXTURES")
	if d == "" {
		d = "testdata"
	}
	data, err := os.ReadFile(filepath.Join(d, name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f fixture) request(t *testing.T) nymv2.Request {
	t.Helper()
	var transcript []byte
	var err error
	if f.Origin != "" {
		transcript, err = verifier.MdocSessionTranscript(f.Origin, f.Nonce, f.Thumbprint)
	} else {
		transcript, err = verifier.MdocSessionTranscriptRedirect(f.ClientID, f.Nonce, f.ResponseURI, f.Thumbprint)
	}
	if err != nil {
		t.Fatal(err)
	}
	return nymv2.Request{
		Query: f.Query, ClientMetadata: f.Metadata, Transcript: transcript, VerifierID: f.ClientID,
		Now: time.Unix(f.Now, 0), Skew: time.Minute, MaxAge: 5 * time.Minute,
		Trust: func(_ context.Context, der []byte) error {
			if !bytes.Equal(der, f.Issuer) {
				return errors.New("unexpected test signer")
			}
			return nil
		},
	}
}

func TestPins(t *testing.T) {
	for _, id := range []string{nymv2.Compact, nymv2.Item, nymv2.CompactAge, nymv2.ItemAge} {
		c, ok := nymv2.Lookup(id)
		if !ok || c.System != id {
			t.Fatal("missing profile", id)
		}
		if !nymv2.Available() {
			if _, err := nymv2.New(nil); !errors.Is(err, nymv2.ErrUnavailable) {
				t.Fatal(err)
			}
			continue
		}
		ctx := t.Context()
		var calls int
		v, err := nymv2.New(func(ctx context.Context, c nymv2.Circuit) ([]byte, error) {
			calls++
			b, err := nymv2.Directory("circuits")(ctx, c)
			if err == nil && calls == 1 {
				b[0] ^= 1
			}
			return b, err
		})
		if err != nil {
			t.Fatal(err)
		}
		if err = v.Preload(ctx, id); !errors.Is(err, nymv2.ErrCircuit) {
			t.Fatalf("tampered circuit: %v", err)
		}
		for range 2 {
			if err = v.Preload(ctx, id); err != nil {
				t.Fatal(err)
			}
		}
		if calls != 2 {
			t.Fatal("did not retry or cache a checked pin")
		}
	}
}

// TestWasmToGo consumes actual WebCrypto + Wasm presentations. The Go transcript
// functions are independent of the wallet handover implementation.
func TestWasmToGo(t *testing.T) {
	if !nymv2.Available() {
		t.Skip("requires native v2")
	}
	for _, name := range []string{"compact", "item", "compact-age", "item-age", "compact-dc", "item-dc", "compact-age-dc", "item-age-dc", "pid-age", "pid-age-dc"} {
		t.Run(name, func(t *testing.T) {
			f := load(t, name)
			ctx := t.Context()
			v, err := nymv2.New(nymv2.Directory("circuits"))
			if err != nil {
				t.Fatal(err)
			}
			req := f.request(t)
			check := func(v *nymv2.Verifier) {
				t.Helper()
				result, err := v.Verify(ctx, req, f.Token)
				if err != nil {
					t.Fatal(err)
				}
				if name == "item-dc" && (result.ReqSet == nil || *result.ReqSet != 0) {
					t.Fatal("missing verified alternative")
				}
				if result.System != f.System || result.ProofTime.Unix() != f.Now {
					t.Fatal("wrong system or proof time")
				}
				if f.Pseudonym == "" {
					if len(result.Pseudonyms) != 0 || !slices.Equal(result.Satisfied, []string{"age_check"}) {
						t.Fatal("unexpected age-only result")
					}
				} else if hex.EncodeToString(result.Pseudonyms["nym"]) != f.Pseudonym || len(result.Satisfied) != 0 {
					t.Fatal("wrong pseudonym or an unasked assertion")
				}
			}
			check(v)
			if embedded, err := nymv2.NewBundled(); err == nil {
				check(embedded)
			} else if !errors.Is(err, nymv2.ErrCircuit) {
				t.Fatal(err)
			}
			reject := func(label string, r nymv2.Request, data json.RawMessage, want error) {
				t.Helper()
				if got, err := v.Verify(ctx, r, data); !errors.Is(err, want) || got.System != "" || got.Pseudonyms != nil || got.Satisfied != nil {
					t.Fatalf("%s: %v", label, err)
				}
			}
			other := f
			other.Nonce += "different"
			reject("replay", other.request(t), f.Token, nymv2.ErrRejected)
			r := req
			r.Now = r.Now.Add(r.MaxAge + time.Second)
			reject("stale", r, f.Token, nymv2.ErrRejected)
			r = req
			r.Now = r.Now.Add(-r.Skew - time.Second)
			reject("future", r, f.Token, nymv2.ErrRejected)
			r = req
			r.Trust = nil
			reject("no issuer policy", r, f.Token, nymv2.ErrSession)
			denied := errors.New("issuer not trusted")
			r.Trust = func(context.Context, []byte) error { return denied }
			reject("issuer", r, f.Token, denied)
			r = req
			r.ClientMetadata = bytes.ReplaceAll(r.ClientMetadata, []byte(f.System), []byte("urn:unsupported"))
			reject("profile not offered", r, f.Token, nymv2.ErrRejected)
			if f.Pseudonym == "" {
				r = req
				r.Query = bytes.ReplaceAll(r.Query, []byte("16+"), []byte("18+"))
				reject("stricter policy", r, f.Token, nymv2.ErrRejected)
			}
			var token map[string][]string
			if err = json.Unmarshal(f.Token, &token); err != nil {
				t.Fatal(err)
			}
			proof, err := base64.RawURLEncoding.DecodeString(token["nym"][0])
			if err != nil {
				t.Fatal(err)
			}
			proof[len(proof)/2] ^= 1
			token["nym"][0] = base64.RawURLEncoding.EncodeToString(proof)
			mutated, err := json.Marshal(token)
			if err != nil {
				t.Fatal(err)
			}
			reject("tampered proof", req, mutated, nymv2.ErrRejected)
			for _, invalid := range []string{`{"nym":["AA"],"nym":["AA"]}`, `{"nym":[]}`, `{"nym":["AA","AA"]}`, `{"nym":["AQ=="]}`, `{"wrong":["AA"]}`, `{"nym":["AA"]}{}`} {
				reject("bad envelope", req, []byte(invalid), nymv2.ErrRejected)
			}
		})
	}
}
