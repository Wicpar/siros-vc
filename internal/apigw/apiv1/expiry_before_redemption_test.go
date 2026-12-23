package apiv1

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/apigw/cache"
	"github.com/sirosfoundation/siros-vc/internal/helpers"
	"github.com/sirosfoundation/siros-vc/pkg/logger"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vci"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newExpiryTestClient(t *testing.T) *Client {
	t.Helper()
	log, err := logger.New("test", "", false)
	require.NoError(t, err)
	return &Client{log: log}
}

func docWithValidity(validNotAfter *time.Time) *model.CompleteDocument {
	return &model.CompleteDocument{
		Meta: &model.MetaData{
			AuthenticSource: "SUNET",
			Scope:           "pid",
			DocumentID:      "doc-1",
			ValidNotAfter:   validNotAfter,
		},
		DocumentData: map[string]any{"family_name": "Svensson"},
	}
}

// The store's refusal happens when the document is read, which is when the
// offer is created. Issuance happens when the wallet turns up, from the
// cached copy. A document whose validity falls between the two passed
// every check on the way in and would be issued anyway.
func TestADocumentThatExpiresBetweenOfferAndRedemptionIsRefused(t *testing.T) {
	client := newExpiryTestClient(t)
	past := time.Now().UTC().Add(-time.Minute)

	err := client.refuseExpiredBeforeRedemption(t.Context(), nil, docWithValidity(&past))

	require.Error(t, err)
	var vciErr *openid4vci.Error
	require.ErrorAs(t, err, &vciErr)
	assert.Equal(t, openid4vci.ErrCredentialRequestDenied, vciErr.Err)
	assert.Contains(t, vciErr.ErrorDescription, "expired before the offer was redeemed")
}

func TestADocumentStillValidAtRedemptionIsIssued(t *testing.T) {
	client := newExpiryTestClient(t)
	future := time.Now().UTC().Add(time.Hour)

	require.NoError(t, client.refuseExpiredBeforeRedemption(t.Context(), nil, docWithValidity(&future)))
}

// Everything that is not a datastore document reaches this check too: a
// document built from an assertion or an external API carries no validity
// and must pass untouched.
func TestADocumentWithNoValidityIsNeverRefusedAtRedemption(t *testing.T) {
	client := newExpiryTestClient(t)

	require.NoError(t, client.refuseExpiredBeforeRedemption(t.Context(), nil, docWithValidity(nil)))
	require.NoError(t, client.refuseExpiredBeforeRedemption(t.Context(), nil, nil))
}

// The check is only worth anything where it runs. Reaching VCICredential
// for real needs DPoP, key proofs and a signing service, so this pins the
// wiring rather than the behaviour, and says so.
func TestVCICredentialChecksExpiryBeforeIssuing(t *testing.T) {
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, "handlers_issuer.go", nil, 0)
	require.NoError(t, err)

	var fn *ast.FuncDecl
	ast.Inspect(parsed, func(n ast.Node) bool {
		decl, ok := n.(*ast.FuncDecl)
		if ok && decl.Name.Name == "VCICredential" && decl.Recv != nil {
			fn = decl
			return false
		}
		return true
	})
	require.NotNil(t, fn, "handlers_issuer.go has no method VCICredential")

	found := false
	ast.Inspect(fn, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "refuseExpiredBeforeRedemption" {
			found = true
			return false
		}
		return true
	})
	assert.True(t, found,
		"VCICredential must call refuseExpiredBeforeRedemption, or a document that expires between offer and redemption is issued anyway")
}

// httphelpers infers the HTTP status from the error STRING, and the phrase
// it matches on is "no document". Rewording this refusal without it turned
// an expected 404 into a 500, so the classification rides on the sentinel
// instead, where rewording cannot reach it.
func TestAnIdentityWithNoIssuableDocumentIsStillNotFound(t *testing.T) {
	log, err := logger.New("test", "", false)
	require.NoError(t, err)

	datastore := newMemoryDatastoreStore()
	identityStore := newMemoryIdentityMappingStore()
	docCache := cache.NewTestMemoryCache[map[string]*model.CompleteDocument](10 * time.Minute)

	client := &Client{
		log:                  log,
		datastoreStore:       datastore,
		identityMappingStore: identityStore,
		cacheService:         &cache.Service{Document: docCache},
	}

	seedMapping(t, identityStore, "SUNET", "person-001", map[string]string{"ssn": "123"})
	seedExpiredDoc(t, datastore, "SUNET", "ehic", "expired", []string{"person-001"},
		map[string]any{"card": "old"})

	err = client.LookupDatastoreByIdentity(t.Context(), "sess-1", "ehic", "SUNET",
		map[string]any{"authentic_source_person_id": "person-001"},
		&model.DatastoreScope{AuthClaims: []string{"authentic_source_person_id"}})

	require.Error(t, err)
	assert.True(t, errors.Is(err, helpers.ErrNoDocumentFound),
		"the refusal must keep its 404 classification independently of its wording")
}
