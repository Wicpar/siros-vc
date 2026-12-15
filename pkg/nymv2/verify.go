package nymv2

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"time"
)

var (
	ErrRejected = errors.New("nymv2: presentation refused")
	ErrSession  = errors.New("nymv2: invalid verifier session")
)

// Request is built from the verifier's own offer and authenticated handover.
// Trust must authorize the exact signer certificate for the requested document.
// The callback's error is returned without translation.
type Request struct {
	Query, ClientMetadata json.RawMessage
	Transcript            []byte
	VerifierID            string
	Now                   time.Time
	Skew, MaxAge          time.Duration
	Trust                 func(context.Context, []byte) error
}

// Result is returned only after both issuer authorization and proof verification.
// Age-only proofs have no pseudonym. Satisfied names verified assertions.
type Result struct {
	System     string
	ProofTime  time.Time
	Pseudonyms map[string][]byte
	Satisfied  []string
	// ReqSet identifies the approved alternative, including index zero.
	ReqSet *int
}

// Verify accepts a raw vp_token object, with exactly one presentation for
// the query. A token can also contain entries for unrelated credential queries.
func (v *Verifier) Verify(ctx context.Context, r Request, vpToken json.RawMessage) (Result, error) {
	if !Available() || v == nil || v.load == nil {
		return Result{}, ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	var query struct {
		ID       string `json:"id"`
		Multiple bool   `json:"multiple"`
	}
	if r.Trust == nil || r.Now.IsZero() || len(r.Transcript) == 0 || r.VerifierID == "" ||
		!validDuration(r.Skew) || !validDuration(r.MaxAge) || r.MaxAge == 0 ||
		json.Unmarshal(r.Query, &query) != nil || query.ID == "" || query.Multiple || !json.Valid(r.ClientMetadata) {
		return Result{}, ErrSession
	}
	req, err := json.Marshal(map[string]any{
		"query": r.Query, "metadata": r.ClientMetadata, "transcript": r.Transcript, "verifier": r.VerifierID,
		"now": r.Now.Unix(), "skew": int64(r.Skew / time.Second), "max_age": int64(r.MaxAge / time.Second),
	})
	if err != nil || len(req) > 2<<20 {
		return Result{}, ErrSession
	}
	token, err := presentation(vpToken, query.ID)
	if err != nil {
		return Result{}, err
	}
	var claim struct {
		System string
		Issuer []byte
	}
	if err = native(req, token, nil, nil, &claim); err != nil {
		return Result{}, err
	}
	circuit, known := Lookup(claim.System)
	if !known || len(claim.Issuer) == 0 {
		return Result{}, ErrRejected
	}
	if err = r.Trust(ctx, bytes.Clone(claim.Issuer)); err != nil {
		return Result{}, fmt.Errorf("nymv2: authorize signer: %w", err)
	}
	archive, err := v.archive(ctx, claim.System)
	if err != nil {
		return Result{}, err
	}
	if err = ctx.Err(); err != nil {
		return Result{}, err
	}
	var verified struct {
		System     string
		Time       int64
		Age        bool
		ReqSet     *int
		Pseudonyms map[string][]byte
	}
	// Re-check the exact same request and presentation with the approved DER.
	if err = native(req, token, claim.Issuer, archive, &verified); err != nil {
		return Result{}, err
	}
	// A pseudonym handle cannot overwrite the local assertion claim.
	_, collision := verified.Pseudonyms["age_check"]
	if collision || verified.System != claim.System || (circuit.AgeOnly && (!verified.Age || len(verified.Pseudonyms) != 0)) ||
		(!circuit.AgeOnly && len(verified.Pseudonyms) != 1) {
		return Result{}, ErrRejected
	}
	if err = ctx.Err(); err != nil {
		return Result{}, err
	}
	result := Result{System: verified.System, ProofTime: time.Unix(verified.Time, 0).UTC(), Pseudonyms: verified.Pseudonyms, ReqSet: verified.ReqSet}
	if verified.Age {
		result.Satisfied = []string{"age_check"}
	}
	return result, nil
}

func validDuration(d time.Duration) bool {
	return d >= 0 && d%time.Second == 0 && d/time.Second <= math.MaxUint32
}

// Read the envelope before JSON maps can erase repeated query identifiers.
func presentation(raw []byte, id string) ([]byte, error) {
	if len(raw) == 0 || len(raw) > 2<<20 {
		return nil, ErrRejected
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, ErrRejected
	}
	seen := make(map[string]bool)
	var selected []string
	for dec.More() {
		key, err := dec.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] {
			return nil, ErrRejected
		}
		seen[name] = true
		if name != id {
			var ignore json.RawMessage
			if dec.Decode(&ignore) != nil {
				return nil, ErrRejected
			}
			continue
		}
		if dec.Decode(&selected) != nil || len(selected) != 1 {
			return nil, ErrRejected
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || len(selected) != 1 {
		return nil, ErrRejected
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrRejected
	}
	encoded := selected[0]
	if len(encoded) == 0 || len(encoded) > 1<<20 {
		return nil, ErrRejected
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.RawURLEncoding.EncodeToString(data) != encoded {
		return nil, ErrRejected
	}
	return data, nil
}
