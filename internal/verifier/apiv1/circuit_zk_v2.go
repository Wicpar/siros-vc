package apiv1

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/nymauth/circuits"
	"github.com/sirosfoundation/siros-vc/internal/verifier/cache"
	"github.com/sirosfoundation/siros-vc/pkg/nymv2"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
	"github.com/sirosfoundation/siros-vc/pkg/sdjwtvc"
)

// verifyV2Scope keeps trust policy and OpenID session ownership in VC. The
// native verifier checks the envelope, statement, time and the pinned circuit.
// Only the values it returns can enter the credential cache.
func (c *Client) verifyV2Scope(ctx context.Context, session *cache.AuthorizationContext, scope string, query openid4vp.CredentialQuery, transcript []byte, raw json.RawMessage, now time.Time) (sdjwtvc.CredentialCache, error) {
	var empty sdjwtvc.CredentialCache
	if len(query.Raw) != 0 || query.Meta.SourceFormat != openid4vp.SourceFormatMsoMdoc ||
		query.Meta.DoctypeValue == "" || query.AllowsMultiple() {
		return empty, errors.New("nym_auth v2 requires one typed mso_mdoc query with a docType")
	}
	// The service publishes a single boolean assertion under age_check.
	// Alternatives with different bounds could otherwise yield the same claim.
	hasAge := false
	for _, item := range query.Req {
		if item.FnID == openid4vp.FunctionAgeCheck {
			if hasAge {
				return empty, errors.New("nym_auth v2 supports one age assertion per query")
			}
			hasAge = true
		}
	}
	if pin := c.cfg.Verifier.NymAuth.VerifierID; pin != "" && pin != session.ClientID {
		return empty, errors.New("nym_auth v2 request client_id differs from the configured verifier_id")
	}
	ids, backends := session.OfferedZkpReqSystemIDs, session.OfferedZkpReqProofSystems
	if err := circuits.CheckV2Offer(ids, backends); err != nil {
		return empty, err
	}
	// Only pass the intersection to Rust. A rolling update can revoke
	// an offered circuit, never add one or resurrect a withdrawn one.
	var idsInUse []string
	for _, id := range ids {
		circuit, _ := nymv2.Lookup(id)
		if slices.Contains(backends, circuit.Backend) && slices.Contains(c.offeredZkpReqSystemIDs(), id) &&
			slices.Contains(c.offeredZkpReqProofSystems(), circuit.Backend) {
			idsInUse = append(idsInUse, id)
		}
	}
	if len(idsInUse) == 0 {
		return empty, errors.New("no nym_auth v2 circuit remains allowed for this session")
	}
	offer := openid4vp.ZkpReqFormat{SystemIDValues: idsInUse, ProofBackendValues: backends}
	metadata, err := json.Marshal(map[string]any{"vp_formats_supported": openid4vp.VPFormatsSupported{ZkpReq: &offer}})
	if err != nil {
		return empty, err
	}
	credentialQuery, err := json.Marshal(query)
	if err != nil {
		return empty, fmt.Errorf("encode the session's credential query: %w", err)
	}
	skew, maxAge := c.circuitZkTolerance()
	verified, err := c.nymV2.Verify(ctx, nymv2.Request{
		Query: credentialQuery, ClientMetadata: metadata,
		Transcript: transcript, VerifierID: session.ClientID,
		Now: now, Skew: skew, MaxAge: maxAge,
		Trust: func(ctx context.Context, der []byte) error {
			// The native verifier binds the exact leaf approved here.
			_, err := c.circuitZkIssuerKey(ctx, openid4vp.ZkpPresentation{
				IssuerKeySet: [][]byte{der},
			}, query.Meta.DoctypeValue, now)
			return err
		},
	}, raw)
	if err != nil {
		if errors.Is(err, nymv2.ErrRejected) {
			return empty, refuseZkpReq(CodeZkpReqProofDidNotVerify, "the nym_auth v2 presentation was refused", err)
		}
		return empty, err
	}
	if !slices.Contains(idsInUse, verified.System) {
		return empty, errors.New("nym_auth v2 returned a system outside the session or current allowlist")
	}
	credential, err := circuitZkCredential(scope, openid4vp.ZkpPresentation{
		SystemID: verified.System, Satisfied: verified.Satisfied,
		HasProofTime: true, ProofTimeText: verified.ProofTime.UTC().Format(openid4vp.ProofTimeLayout),
	}, verified.Pseudonyms)
	if err != nil {
		return empty, err
	}
	if verified.ReqSet != nil {
		if _, collision := credential.Credential["req_set"]; collision {
			return empty, errors.New("nym_auth v2 result would overwrite req_set")
		}
		credential.Credential["req_set"] = *verified.ReqSet
		credential.Claims = mapToDisclosers(credential.Credential)
	}
	return credential, nil
}

// The RP's OAuth client_id and nonce are unrelated to the wallet challenge.
// The OIDC endpoint caches its encryption key by session ID. Only the local
// verification copy uses the wallet-facing inputs.
func (c *Client) v2OIDCSession(session *cache.AuthorizationContext, encrypted bool) (*cache.AuthorizationContext, error) {
	if c.nymV2 == nil || session.DCQLQuery == nil {
		return session, nil
	}
	for _, query := range session.DCQLQuery.Credentials {
		if !openid4vp.IsZkpReqFormat(query.Format) {
			continue
		}
		if !encrypted || session.RequestObjectNonce == "" || c.cfg.Verifier.OIDCRelyingPartyResponseMode() != openid4vp.ResponseModeDirectPostJWT {
			return nil, errors.New("nym_auth v2 requires the encrypted OIDC request-object session")
		}
		clientID, err := c.cfg.Verifier.VerifierClientID(c.pkiSigningCert)
		if err != nil {
			return nil, err
		}
		responseURI, err := url.JoinPath(c.cfg.Verifier.PublicURL, "/verification/oidc-direct_post")
		if err != nil {
			return nil, err
		}
		wallet := *session
		wallet.ResponseMode = openid4vp.ResponseModeDirectPostJWT
		wallet.Nonce, wallet.ClientID = session.RequestObjectNonce, clientID
		wallet.EphemeralEncryptionKeyID = session.SessionID
		wallet.ZkResponseURI = responseURI
		return &wallet, nil
	}
	return session, nil
}
