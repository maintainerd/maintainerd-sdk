package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"sync"
	"time"
)

const (
	// jwksMaxAge is how long a fetched key set is trusted before the next lookup
	// refetches it, so a removed (revoked) key stops verifying within this window.
	jwksMaxAge = 15 * time.Minute
	// jwksMinRefetch throttles refetches triggered by an unknown kid or an empty set.
	// It is short on purpose: auth and its resource servers start together, and the
	// old 5-minute library default left a fresh stack 401ing every call (ECO-012).
	jwksMinRefetch = 10 * time.Second
)

// jwksCache holds Auth's public keys by kid. It fetches on demand: at boot (errors
// tolerated, auth may not be up yet), on an unknown kid, and once the set is older
// than jwksMaxAge — each refetch at most once per jwksMinRefetch.
type jwksCache struct {
	url string
	hc  *http.Client

	mu        sync.Mutex
	keys      map[string]crypto.PublicKey
	loadedAt  time.Time
	attempted time.Time
}

// shortcut: the fetch runs under the lock, so concurrent verifications wait (at most
// the 5s client timeout) during a refresh; move the fetch out of the lock if that shows up.
func (c *jwksCache) key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k, ok := c.keys[kid]
	if (!ok || time.Since(c.loadedAt) > jwksMaxAge) && time.Since(c.attempted) >= jwksMinRefetch {
		_ = c.refreshLocked(ctx) // on failure keep serving the last good set
		k, ok = c.keys[kid]
	}
	if !ok {
		return nil, fmt.Errorf("auth: no JWKS key for kid %q", kid)
	}
	return k, nil
}

// ready reports whether keys are loaded, fetching (throttled) when none are: a
// readiness probe must not wait for a token that an unready replica never receives.
func (c *jwksCache) ready() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.keys) == 0 && time.Since(c.attempted) >= jwksMinRefetch {
		_ = c.refreshLocked(context.Background()) // bounded by the client's 5s timeout
	}
	return len(c.keys) > 0
}

func (c *jwksCache) refreshLocked(ctx context.Context) error {
	c.attempted = time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("auth: fetch JWKS: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("auth: fetch JWKS: status %d", resp.StatusCode)
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return fmt.Errorf("auth: decode JWKS: %w", err)
	}
	keys := make(map[string]crypto.PublicKey, len(set.Keys))
	for _, j := range set.Keys {
		if j.Kid == "" || (j.Use != "" && j.Use != "sig") {
			continue
		}
		if pub, err := j.publicKey(); err == nil {
			keys[j.Kid] = pub
		}
	}
	c.keys, c.loadedAt = keys, time.Now()
	return nil
}

// jwk is the subset of RFC 7517 this SDK verifies with: RSA (RS256/PS256) and EC
// P-256 (ES256). The JWK "alg" member is ignored on purpose: Auth labels every key
// RS256 while a tenant may sign PS256 with that same key (TOK-011); the token's own
// alg is constrained by the parser's allow-list instead.
type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (j jwk) publicKey() (crypto.PublicKey, error) {
	dec := base64.RawURLEncoding.DecodeString
	switch j.Kty {
	case "RSA":
		n, err1 := dec(j.N)
		e, err2 := dec(j.E)
		if err := errors.Join(err1, err2); err != nil || len(n) == 0 || len(e) == 0 || len(e) > 4 {
			return nil, errors.New("auth: malformed RSA JWK")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 {
			return nil, errors.New("auth: RSA JWK shorter than 2048 bits")
		}
		return pub, nil
	case "EC":
		x, err1 := dec(j.X)
		y, err2 := dec(j.Y)
		if j.Crv != "P-256" || errors.Join(err1, err2) != nil || len(x) != 32 || len(y) != 32 {
			return nil, errors.New("auth: unsupported or malformed EC JWK")
		}
		return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	}
	return nil, fmt.Errorf("auth: unsupported JWK kty %q", j.Kty)
}

// thumbprint is the RFC 7638 SHA-256 JWK thumbprint (what Auth stamps as cnf.jkt).
// Call it only after publicKey succeeded, so every member is plain base64url.
func (j jwk) thumbprint() string {
	var canonical string
	if j.Kty == "EC" {
		canonical = `{"crv":"` + j.Crv + `","kty":"EC","x":"` + j.X + `","y":"` + j.Y + `"}`
	} else {
		canonical = `{"e":"` + j.E + `","kty":"RSA","n":"` + j.N + `"}`
	}
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
