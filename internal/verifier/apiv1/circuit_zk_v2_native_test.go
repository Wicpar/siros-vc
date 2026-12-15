//go:build nymv2 && cgo

package apiv1

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/nymauth"
	"github.com/sirosfoundation/siros-vc/internal/nymauth/circuits"
	"github.com/sirosfoundation/siros-vc/internal/verifier/cache"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/nymv2"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vp"
	"github.com/stretchr/testify/require"
)

// The wallet tokens include real proofs. Only the external PDP is simulated.
func TestV2WalletProofsAtVerifier(t *testing.T) {
	root := filepath.Join("..", "..", "..", "pkg", "nymv2")
	for _, profile := range []string{"compact", "item", "compact-age", "item-age", "pid-age"} {
		for _, suffix := range []string{"", "-dc"} {
			t.Run(profile+suffix, func(t *testing.T) {
				raw, err := os.ReadFile(filepath.Join(root, "testdata", profile+suffix+".json"))
				require.NoError(t, err)
				var f struct {
					Query                                        openid4vp.CredentialQuery
					Metadata                                     openid4vp.ClientMetadata
					Token                                        json.RawMessage
					ClientID, Nonce, Origin, ResponseURI, System string
					Thumbprint                                   []byte
					Now                                          int64
				}
				require.NoError(t, json.Unmarshal(raw, &f))
				require.Empty(t, f.Query.Raw)
				pdp := &fakeTrustEvaluator{trusted: true}
				c := refusalClient(t, pdp)
				cfg := c.cfg.Verifier
				cfg.PreferredVPFormats = f.Metadata.VPFormatsSupported
				cfg.NymAuth = model.NymAuthVerifier{
					Enable: true, V2: &model.NymAuthV2{CircuitDir: filepath.Join(root, "circuits")},
				}
				c.nymV2, err = circuits.NewV2(t.Context(), cfg)
				require.NoError(t, err)
				session := &cache.AuthorizationContext{
					ClientID: f.ClientID, Nonce: f.Nonce,
					OfferedZkpReqSystemIDs:    c.offeredZkpReqSystemIDs(),
					OfferedZkpReqProofSystems: c.offeredZkpReqProofSystems(),
				}
				build := circuitZkTranscripts[circuitZkChannelFor(f.Origin != "")]
				transcript, err := build(f.Origin, session.ClientID, session.Nonce, f.ResponseURI, f.Thumbprint)
				require.NoError(t, err)
				now := time.Unix(f.Now, 0)
				got, err := c.verifyV2Scope(t.Context(), session, "test", f.Query, transcript, f.Token, now)
				require.NoError(t, err)
				require.NotNil(t, pdp.seen)
				require.Equal(t, f.Query.Meta.DoctypeValue, pdp.seen.DocType)
				require.Equal(t, f.System, got.Credential[nymauth.ClaimCircuitID])
				circuit, ok := nymv2.Lookup(f.System)
				require.True(t, ok)
				require.Equal(t, circuit.Backend, got.Credential[nymauth.ClaimProofSystem])
				require.Equal(t, now.UTC().Format(openid4vp.ProofTimeLayout), got.Credential[nymauth.ClaimProofTime])
				if circuit.AgeOnly {
					require.Equal(t, true, got.Credential["age_check"])
					require.NotContains(t, got.Credential, "nym")
				} else {
					require.NotEmpty(t, got.Credential["nym"])
				}
				pdp.trusted = false
				_, err = c.verifyV2Scope(t.Context(), session, "test", f.Query, transcript, f.Token, now)
				assertRefusal(t, err, CodeZkpReqIssuerNotTrusted)
				pdp.trusted = true
				_, err = c.verifyV2Scope(t.Context(), session, "test", f.Query, transcript, f.Token, now.Add(time.Hour))
				assertRefusal(t, err, CodeZkpReqProofDidNotVerify)
				session.OfferedZkpReqSystemIDs = nil
				_, err = c.verifyV2Scope(t.Context(), session, "test", f.Query, transcript, f.Token, now)
				require.Error(t, err)
			})
		}
	}
}
