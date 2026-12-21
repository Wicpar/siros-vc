package verifier

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
	nymv2 "github.com/sirosfoundation/siros-wallet-core/proving/nymauth"
)

// LongfellowVerifier is one pinned verifier from the wallet-core Go bundle.
type LongfellowVerifier interface {
	Verify(context.Context, nymv2.Request, []byte) (nymv2.Result, error)
}

// NewLongfellowV2 adapts the complete 0.7 proof, including SSC-only assertions.
func NewLongfellowV2(v LongfellowVerifier, pin string, skew, maxAge time.Duration, trust IssuerTrust) PresentationBackend {
	return func(ctx context.Context, in PresentationRequest, proof openid4vp.EncodedZkpPresentation) (VerifiedPresentation, error) {
		var empty VerifiedPresentation
		query := in.Query
		if len(query.Raw) != 0 || query.Meta.SourceFormat != openid4vp.SourceFormatMsoMdoc ||
			query.Meta.DoctypeValue == "" || query.AllowsMultiple() {
			return empty, errors.New("nym_auth v2 requires one typed mso_mdoc query with a docType")
		}
		// The service publishes a single boolean assertion under age_check.
		// Alternatives with different bounds could otherwise yield the same claim.
		pseudonyms := make(map[string]bool)
		hasAge := false
		for _, item := range query.Req {
			switch item.FnID {
			case openid4vp.FunctionPseudonym:
				if item.Return != "" {
					pseudonyms[item.Return] = true
				}
			case openid4vp.FunctionAgeCheck:
				if hasAge {
					return empty, errors.New("nym_auth v2 supports one age assertion per query")
				}
				hasAge = true
			}
		}
		if pin != "" && pin != in.ClientID {
			return empty, errors.New("nym_auth v2 request client_id differs from the configured verifier_id")
		}

		encoded, err := json.Marshal(query)
		if err != nil {
			return empty, err
		}
		result, err := v.Verify(ctx, nymv2.Request{
			Query: encoded, Transcript: in.Transcript, VerifierID: in.ClientID,
			Now: in.Now, Skew: skew, MaxAge: maxAge,
			Trust: func(ctx context.Context, der []byte) error {
				return trust(ctx, der, query.Meta.DoctypeValue, in.Now)
			},
		}, proof.CBOR)
		if errors.Is(err, nymv2.ErrRejected) {
			return empty, ErrProofRejected
		}
		if err != nil {
			return empty, err
		}
		// A selected _req_set may return fewer handles than the query declares.
		// Only the age predicate may introduce the implicit age_check claim.
		for handle := range result.Pseudonyms {
			if handle == openid4vp.FunctionAgeCheck || !pseudonyms[handle] {
				return empty, errors.New("nym_auth v2 returned an unexpected pseudonym handle")
			}
		}
		for _, handle := range result.Satisfied {
			if !hasAge || handle != openid4vp.FunctionAgeCheck {
				return empty, errors.New("nym_auth v2 returned an unexpected assertion")
			}
		}
		return VerifiedPresentation{
			SystemID: result.System, ProofTime: result.ProofTime.UTC().Format(openid4vp.ProofTimeLayout),
			Satisfied: result.Satisfied, Pseudonyms: result.Pseudonyms, ReqSet: result.ReqSet,
		}, nil
	}
}
