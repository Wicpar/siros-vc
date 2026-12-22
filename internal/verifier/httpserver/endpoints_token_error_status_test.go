package httpserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The token endpoint's errors are tested through a route that writes the
// handler's return value the way the real one does - any non-nil response
// with 200. That wrapper is where the bug was: a handler can set whatever
// status it likes and still be overwritten by it, so a test calling the
// handler directly would pass while every client saw 200.
func tokenErrorRoute(t *testing.T, s *Service, code, description string) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/token", func(c *gin.Context) {
		response, err := s.tokenFailure(c, code, description)
		if err != nil {
			t.Errorf("tokenFailure reported an error: %v", err)
		}
		if response != nil {
			c.JSON(http.StatusOK, response)
		}
	})
	return r
}

func postToken(t *testing.T, s *Service, code, description, authorization string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/token", nil)
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	tokenErrorRoute(t, s, code, description).ServeHTTP(w, req)
	return w
}

// TestATokenErrorIsNotAnHTTP200 is the issue itself: RFC 6749 section 5.2
// gives each code a status, and a client that reads 200 as success treats a
// refusal as a token.
func TestATokenErrorIsNotAnHTTP200(t *testing.T) {
	s := &Service{}
	for name, tc := range map[string]struct {
		code string
		want int
	}{
		"invalid_request":        {"invalid_request", http.StatusBadRequest},
		"invalid_grant":          {"invalid_grant", http.StatusBadRequest},
		"unsupported_grant_type": {"unsupported_grant_type", http.StatusBadRequest},
		"invalid_client":         {"invalid_client", http.StatusUnauthorized},
		"server_error":           {"server_error", http.StatusInternalServerError},
		"an unmapped code":       {"invalid_scope", http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			w := postToken(t, s, tc.code, "it did not work", "")
			assert.Equal(t, tc.want, w.Code, "RFC 6749 section 5.2 status for %s", tc.code)
			assert.NotEqual(t, http.StatusOK, w.Code, "an error must not be reported as success")

			var body map[string]string
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
			assert.Equal(t, tc.code, body["error"])
			assert.Equal(t, "it did not work", body["error_description"])
		})
	}
}

// TestAnErrorResponseIsNotCacheable: section 5.1 requires these headers on
// the token endpoint, and an error response is still one of its responses.
func TestAnErrorResponseIsNotCacheable(t *testing.T) {
	w := postToken(t, &Service{}, "invalid_grant", "no", "")
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	assert.Equal(t, "no-cache", w.Header().Get("Pragma"))
}

// TestAFailedHeaderAuthIsToldWhichSchemeFailed. Section 5.2 makes
// WWW-Authenticate a MUST when the client authenticated through the
// Authorization header.
func TestAFailedHeaderAuthIsToldWhichSchemeFailed(t *testing.T) {
	t.Run("basic auth gets the scheme back", func(t *testing.T) {
		w := postToken(t, &Service{}, "invalid_client", "who are you", "Basic dXNlcjpwdw==")
		assert.Equal(t, http.StatusUnauthorized, w.Code)
		assert.Equal(t, `Basic realm="token"`, w.Header().Get("WWW-Authenticate"))
	})

	t.Run("no Authorization header, no challenge", func(t *testing.T) {
		w := postToken(t, &Service{}, "invalid_client", "who are you", "")
		assert.Equal(t, http.StatusUnauthorized, w.Code)
		assert.Empty(t, w.Header().Get("WWW-Authenticate"),
			"a client that did not use the header has no scheme to be challenged on")
	})

	t.Run("a challenge belongs to invalid_client alone", func(t *testing.T) {
		w := postToken(t, &Service{}, "invalid_grant", "bad code", "Basic dXNlcjpwdw==")
		assert.Empty(t, w.Header().Get("WWW-Authenticate"),
			"the grant was wrong, not the client's authentication")
	})
}

func TestAuthScheme(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"basic":         {"Basic dXNlcjpwdw==", "Basic"},
		"bearer":        {"Bearer abc", "Bearer"},
		"no space":      {"Basic", ""},
		"empty":         {"", ""},
		"leading space": {" dXNlcjpwdw==", ""},
		"scheme only":   {"Basic ", "Basic"},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, authScheme(tc.in))
		})
	}
}
