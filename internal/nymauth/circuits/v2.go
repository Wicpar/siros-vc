package circuits

import (
	"context"
	"fmt"
	"slices"

	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/nymv2"
)

// NewV2 resolves the v2 offer before the first wallet request. Each catalogue
// ID already pins its artifact and backend, so there is no second allowlist.
func NewV2(ctx context.Context, cfg *model.Verifier) (*nymv2.Verifier, error) {
	options := cfg.NymAuth
	if !options.Enable || options.V2 == nil {
		return nil, fmt.Errorf("verifier.nym_auth.v2 is not enabled")
	}
	if cfg.ClientIDScheme != "" && cfg.ClientIDScheme != "x509_san_dns" {
		return nil, fmt.Errorf("verifier.nym_auth.v2 requires client_id_scheme: x509_san_dns")
	}
	if options.VerifierID != "" {
		id, err := cfg.VerifierClientID(nil)
		if err != nil || id != options.VerifierID {
			return nil, fmt.Errorf("verifier.nym_auth.verifier_id must match the v2 request client_id")
		}
	}
	if len(options.Circuits.Allow) > 0 || len(options.Circuits.Sources) > 0 {
		return nil, fmt.Errorf("verifier.nym_auth.v2 and legacy circuits are mutually exclusive")
	}
	formats := cfg.PreferredVPFormats
	if formats == nil || formats.ZkpReq == nil || len(formats.ZkpReq.SystemIDValues) == 0 {
		return nil, fmt.Errorf("verifier.nym_auth.v2 requires explicit preferred_vp_formats.zkp_req.system_id_values")
	}
	offer := formats.ZkpReq
	if len(offer.Extra) != 0 || (offer.ProofSystemValues != nil && offer.ProofBackendValues != nil) {
		return nil, fmt.Errorf("set system_id_values and one backend filter for verifier.nym_auth.v2")
	}
	if err := CheckV2Offer(offer.SystemIDValues, offer.Backends()); err != nil {
		return nil, err
	}
	if !nymv2.Available() {
		return nil, fmt.Errorf("verifier.nym_auth.v2 requires the nymv2 build tag and cgo")
	}
	var loader nymv2.Loader
	if dir := options.V2.CircuitDir; dir != "" {
		loader = nymv2.Directory(dir)
	}
	v, err := nymv2.New(loader)
	if err != nil {
		return nil, err
	}
	for _, system := range offer.SystemIDValues {
		circuit, _ := nymv2.Lookup(system)
		if !slices.Contains(offer.Backends(), circuit.Backend) {
			continue
		}
		if err := v.Preload(ctx, system); err != nil {
			return nil, fmt.Errorf("preload nym_auth v2 circuit %q: %w", system, err)
		}
	}
	return v, nil
}

// CheckV2Offer checks both the operator's offer and the snapshot on the
// session. Never substitute a current offer for a missing session snapshot.
func CheckV2Offer(systems, backends []string) error {
	if len(systems) == 0 || len(backends) == 0 {
		return fmt.Errorf("nym_auth v2 requires nonempty system_id_values and proof_backend_values")
	}
	allowed := make(map[string]bool)
	for _, system := range systems {
		c, ok := nymv2.Lookup(system)
		if !ok {
			return fmt.Errorf("nym_auth v2 system %q is unknown", system)
		}
		allowed[c.Backend] = true
	}
	for _, backend := range backends {
		if !allowed[backend] {
			return fmt.Errorf("nym_auth v2 backend %q has no corresponding system in the offer", backend)
		}
	}
	return nil
}
