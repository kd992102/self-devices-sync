package cfauth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func signTestJWT(t *testing.T, priv *rsa.PrivateKey, header map[string]any, payload map[string]any) string {
	t.Helper()
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	pb, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	hEnc := base64.RawURLEncoding.EncodeToString(hb)
	pEnc := base64.RawURLEncoding.EncodeToString(pb)
	input := hEnc + "." + pEnc
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestVerifierValidAndAttackCases(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	otherPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate other rsa key: %v", err)
	}

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn-cgi/access/certs" {
			http.NotFound(w, r)
			return
		}
		eBytes := big.NewInt(int64(priv.PublicKey.E)).Bytes()
		resp := jwksResponse{
			Keys: []jwkKey{
				{
					Kid: "kid-1",
					Kty: "RSA",
					Alg: "RS256",
					Use: "sig",
					N:   base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
					E:   base64.RawURLEncoding.EncodeToString(eBytes),
				},
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer jwksSrv.Close()

	v, err := NewVerifier(jwksSrv.URL, "aud-test-123")
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	v.client = jwksSrv.Client()

	ctx := context.Background()
	now := time.Now().UTC()

	// 1. Valid JWT
	validToken := signTestJWT(t, priv,
		map[string]any{"alg": "RS256", "kid": "kid-1"},
		map[string]any{
			"iss":   jwksSrv.URL,
			"aud":   []string{"aud-test-123"},
			"email": "Alice@Example.com",
			"sub":   "google-sub-1",
			"exp":   now.Add(10 * time.Minute).Unix(),
		},
	)
	claims, err := v.VerifyToken(ctx, validToken)
	if err != nil {
		t.Fatalf("VerifyToken valid failed: %v", err)
	}
	if claims.Email != "alice@example.com" || claims.Subject != "google-sub-1" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	// 2. Forged signature (signed with attacker's RSA key)
	forged := signTestJWT(t, otherPriv,
		map[string]any{"alg": "RS256", "kid": "kid-1"},
		map[string]any{
			"iss":   jwksSrv.URL,
			"aud":   []string{"aud-test-123"},
			"email": "alice@example.com",
			"exp":   now.Add(10 * time.Minute).Unix(),
		},
	)
	if _, err := v.VerifyToken(ctx, forged); !errors.Is(err, ErrSignatureCheck) {
		t.Fatalf("expected ErrSignatureCheck for forged token, got %v", err)
	}

	// 3. alg:none attack
	algNone := signTestJWT(t, priv,
		map[string]any{"alg": "none", "kid": "kid-1"},
		map[string]any{
			"iss":   jwksSrv.URL,
			"aud":   []string{"aud-test-123"},
			"email": "alice@example.com",
			"exp":   now.Add(10 * time.Minute).Unix(),
		},
	)
	if _, err := v.VerifyToken(ctx, algNone); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for alg:none, got %v", err)
	}

	// 4. Expired token
	expired := signTestJWT(t, priv,
		map[string]any{"alg": "RS256", "kid": "kid-1"},
		map[string]any{
			"iss":   jwksSrv.URL,
			"aud":   []string{"aud-test-123"},
			"email": "alice@example.com",
			"exp":   now.Add(-5 * time.Minute).Unix(),
		},
	)
	if _, err := v.VerifyToken(ctx, expired); !errors.Is(err, ErrExpiredToken) {
		t.Fatalf("expected ErrExpiredToken, got %v", err)
	}

	// 5. Wrong audience
	wrongAud := signTestJWT(t, priv,
		map[string]any{"alg": "RS256", "kid": "kid-1"},
		map[string]any{
			"iss":   jwksSrv.URL,
			"aud":   []string{"other-app-aud"},
			"email": "alice@example.com",
			"exp":   now.Add(10 * time.Minute).Unix(),
		},
	)
	if _, err := v.VerifyToken(ctx, wrongAud); !errors.Is(err, ErrInvalidAud) {
		t.Fatalf("expected ErrInvalidAud, got %v", err)
	}

	// 6. Wrong issuer
	wrongIss := signTestJWT(t, priv,
		map[string]any{"alg": "RS256", "kid": "kid-1"},
		map[string]any{
			"iss":   "https://evil.cloudflareaccess.com",
			"aud":   []string{"aud-test-123"},
			"email": "alice@example.com",
			"exp":   now.Add(10 * time.Minute).Unix(),
		},
	)
	if _, err := v.VerifyToken(ctx, wrongIss); !errors.Is(err, ErrInvalidIssuer) {
		t.Fatalf("expected ErrInvalidIssuer, got %v", err)
	}
}
