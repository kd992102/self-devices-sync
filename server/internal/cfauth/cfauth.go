package cfauth

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

var (
	ErrMissingToken   = errors.New("missing Cloudflare Access JWT")
	ErrInvalidToken   = errors.New("invalid Cloudflare Access JWT")
	ErrExpiredToken   = errors.New("expired Cloudflare Access JWT")
	ErrInvalidIssuer  = errors.New("Cloudflare Access JWT issuer mismatch")
	ErrInvalidAud     = errors.New("Cloudflare Access JWT audience mismatch")
	ErrMissingEmail   = errors.New("Cloudflare Access JWT missing email claim")
	ErrKeyNotFound    = errors.New("Cloudflare Access signing key not found")
	ErrSignatureCheck = errors.New("Cloudflare Access JWT signature verification failed")
)

const (
	HeaderJWTAssertion = "Cf-Access-Jwt-Assertion"
	defaultCacheTTL    = 10 * time.Minute
	minRefreshInterval = 10 * time.Second
	clockSkewLeeway    = 30 * time.Second
)

type Claims struct {
	Email   string
	Subject string
	Issuer  string
	Aud     []string
	Exp     time.Time
}

type jwksResponse struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// Verifier cryptographically verifies Cloudflare Access RS256 JWT assertions
// against the team's public JWKS endpoint using only the Go standard library.
type Verifier struct {
	issuer   string
	certsURL string
	audience string
	client   *http.Client
	nowFn    func() time.Time

	mu          sync.RWMutex
	keys        map[string]*rsa.PublicKey
	fetchedAt   time.Time
	lastAttempt time.Time
}

// NewVerifier creates a Cloudflare Access JWT verifier.
// teamDomain may be "myteam.cloudflareaccess.com" or "https://myteam.cloudflareaccess.com".
func NewVerifier(teamDomain, audience string) (*Verifier, error) {
	domain := strings.TrimSpace(teamDomain)
	domain = strings.TrimSuffix(domain, "/")
	if domain == "" {
		return nil, errors.New("CF_TEAM_DOMAIN is required")
	}
	if !strings.HasPrefix(domain, "https://") && !strings.HasPrefix(domain, "http://") {
		domain = "https://" + domain
	}
	aud := strings.TrimSpace(audience)
	if aud == "" {
		return nil, errors.New("CF_ACCESS_AUD is required")
	}
	return &Verifier{
		issuer:   domain,
		certsURL: domain + "/cdn-cgi/access/certs",
		audience: aud,
		client:   &http.Client{Timeout: 10 * time.Second},
		nowFn:    time.Now,
		keys:     make(map[string]*rsa.PublicKey),
	}, nil
}

// VerifyRequest extracts and cryptographically verifies the Cf-Access-Jwt-Assertion header.
func (v *Verifier) VerifyRequest(r *http.Request) (*Claims, error) {
	raw := strings.TrimSpace(r.Header.Get(HeaderJWTAssertion))
	if raw == "" {
		return nil, ErrMissingToken
	}
	return v.VerifyToken(r.Context(), raw)
}

func (v *Verifier) VerifyToken(ctx context.Context, rawJWT string) (*Claims, error) {
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 {
		return nil, ErrInvalidToken
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrInvalidToken
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return nil, ErrInvalidToken
	}
	// Strictly require RS256 to prevent alg:none or symmetric key confusion attacks.
	if hdr.Alg != "RS256" {
		return nil, ErrInvalidToken
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalidToken
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, ErrInvalidToken
	}

	var rawClaims struct {
		Iss   string          `json:"iss"`
		Sub   string          `json:"sub"`
		Email string          `json:"email"`
		Aud   json.RawMessage `json:"aud"`
		Exp   int64           `json:"exp"`
		Nbf   int64           `json:"nbf"`
	}
	if err := json.Unmarshal(payloadBytes, &rawClaims); err != nil {
		return nil, ErrInvalidToken
	}

	if strings.TrimSuffix(rawClaims.Iss, "/") != v.issuer {
		return nil, ErrInvalidIssuer
	}

	audList, err := parseAudience(rawClaims.Aud)
	if err != nil || !containsAudience(audList, v.audience) {
		return nil, ErrInvalidAud
	}

	now := v.nowFn().UTC()
	if rawClaims.Exp <= 0 || now.After(time.Unix(rawClaims.Exp, 0).Add(clockSkewLeeway)) {
		return nil, ErrExpiredToken
	}
	if rawClaims.Nbf > 0 && now.Add(clockSkewLeeway).Before(time.Unix(rawClaims.Nbf, 0)) {
		return nil, ErrInvalidToken
	}

	email := strings.ToLower(strings.TrimSpace(rawClaims.Email))
	if email == "" {
		return nil, ErrMissingEmail
	}

	candidates, err := v.getKeys(ctx, hdr.Kid)
	if err != nil {
		return nil, err
	}

	signingInput := parts[0] + "." + parts[1]
	digest := sha256.Sum256([]byte(signingInput))

	verified := false
	for _, pub := range candidates {
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sigBytes) == nil {
			verified = true
			break
		}
	}
	if !verified {
		return nil, ErrSignatureCheck
	}

	return &Claims{
		Email:   email,
		Subject: rawClaims.Sub,
		Issuer:  rawClaims.Iss,
		Aud:     audList,
		Exp:     time.Unix(rawClaims.Exp, 0).UTC(),
	}, nil
}

func parseAudience(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty aud")
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return []string{single}, nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return list, nil
	}
	return nil, errors.New("invalid aud format")
}

func containsAudience(list []string, target string) bool {
	for _, item := range list {
		if subtle.ConstantTimeCompare([]byte(item), []byte(target)) == 1 {
			return true
		}
	}
	return false
}

func (v *Verifier) getKeys(ctx context.Context, kid string) ([]*rsa.PublicKey, error) {
	now := v.nowFn()
	v.mu.RLock()
	fresh := len(v.keys) > 0 && now.Sub(v.fetchedAt) < defaultCacheTTL
	var cached []*rsa.PublicKey
	if fresh {
		if kid != "" {
			if k, ok := v.keys[kid]; ok {
				cached = []*rsa.PublicKey{k}
			}
		} else {
			for _, k := range v.keys {
				cached = append(cached, k)
			}
		}
	}
	v.mu.RUnlock()

	if len(cached) > 0 {
		return cached, nil
	}

	if err := v.refreshKeys(ctx); err != nil {
		return nil, err
	}

	v.mu.RLock()
	defer v.mu.RUnlock()
	if kid != "" {
		if k, ok := v.keys[kid]; ok {
			return []*rsa.PublicKey{k}, nil
		}
		return nil, ErrKeyNotFound
	}
	out := make([]*rsa.PublicKey, 0, len(v.keys))
	for _, k := range v.keys {
		out = append(out, k)
	}
	if len(out) == 0 {
		return nil, ErrKeyNotFound
	}
	return out, nil
}

func (v *Verifier) refreshKeys(ctx context.Context) error {
	v.mu.Lock()
	now := v.nowFn()
	if !v.lastAttempt.IsZero() && now.Sub(v.lastAttempt) < minRefreshInterval && len(v.keys) > 0 {
		v.mu.Unlock()
		return nil
	}
	v.lastAttempt = now
	v.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.certsURL, nil)
	if err != nil {
		return fmt.Errorf("create jwks request: %w", err)
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch cloudflare jwks: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("cloudflare jwks returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return fmt.Errorf("read cloudflare jwks: %w", err)
	}

	var jwks jwksResponse
	if err := json.Unmarshal(body, &jwks); err != nil {
		return fmt.Errorf("parse cloudflare jwks: %w", err)
	}

	parsed := make(map[string]*rsa.PublicKey)
	for _, k := range jwks.Keys {
		if k.Kty != "RSA" || k.N == "" || k.E == "" {
			continue
		}
		pub, err := parseRSAPublicKey(k.N, k.E)
		if err != nil {
			continue
		}
		id := k.Kid
		if id == "" {
			id = fmt.Sprintf("key-%d", len(parsed))
		}
		parsed[id] = pub
	}
	if len(parsed) == 0 {
		return errors.New("no valid RSA keys in cloudflare jwks")
	}

	v.mu.Lock()
	v.keys = parsed
	v.fetchedAt = v.nowFn()
	v.mu.Unlock()
	return nil
}

func parseRSAPublicKey(nB64, eB64 string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(nB64)
	if err != nil {
		return nil, err
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eB64)
	if err != nil {
		return nil, err
	}
	n := new(big.Int).SetBytes(nBytes)
	e := 0
	for _, b := range eBytes {
		e = (e << 8) | int(b)
	}
	if e < 3 || n.BitLen() < 2048 {
		return nil, errors.New("weak or invalid RSA public key")
	}
	return &rsa.PublicKey{N: n, E: e}, nil
}
