package sip

import (
	"crypto/md5" // #nosec G501 -- SIP digest auth (RFC 3261) requires MD5
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"hash"
	"strings"
)

// Authorize adds to req the digest credentials (RFC 2617, RFC 7616) that
// answer challenge, a 401 or a 407: an Authorization header for the
// WWW-Authenticate of a 401, a Proxy-Authorization header for the
// Proxy-Authenticate of a 407. Earlier credentials of that name are
// replaced.
//
// The challenge used is the topmost Digest one siptwin supports (RFC 8760
// section 2.4): the algorithm MD5 (or none), SHA-256 or SHA-512-256, and
// the qop auth (or none).
func Authorize(req, challenge *Message, user, password string) error {
	var from, to string
	switch challenge.StatusCode() {
	case 401:
		from, to = "WWW-Authenticate", "Authorization"
	case 407:
		from, to = "Proxy-Authenticate", "Proxy-Authorization"
	default:
		return fmt.Errorf("authorize: %s is not a 401 or 407 challenge", challenge.Summary())
	}
	values := challenge.Values(from)
	if len(values) == 0 {
		return fmt.Errorf("authorize: %s has no %s header", challenge.Summary(), from)
	}
	for _, v := range values {
		if c, ok := parseChallenge(v); ok {
			req.Set(to, c.credentials(req.Method(), req.RequestURI(), user, password, NewID()))
			return nil
		}
	}
	return fmt.Errorf("authorize: no Digest challenge with algorithm MD5, SHA-256 or SHA-512-256, and qop auth or none in %s: %s",
		from, strings.Join(values, " | "))
}

// digestHashes are the digest algorithms siptwin answers, by upper-case
// name (RFC 8760 section 2.7). The -sess variants are not supported.
var digestHashes = map[string]func() hash.Hash{
	"MD5":         md5.New,
	"SHA-256":     sha256.New,
	"SHA-512-256": sha512.New512_256,
}

// digestChallenge is one Digest challenge of a WWW-Authenticate or
// Proxy-Authenticate header.
type digestChallenge struct {
	realm, nonce string
	opaque       string
	hasOpaque    bool
	qop          bool   // send qop=auth in the response
	algorithm    string // a key of digestHashes
}

// parseChallenge reads a challenge such as
// Digest realm="x", nonce="y", algorithm=MD5, qop="auth,auth-int".
// ok is false when it is not Digest, lacks its realm or nonce, or asks
// for what siptwin cannot do, such as AKA, SHA-256-sess or auth-int alone.
//
// Without qop, an MD5 challenge is answered without qop, as servers that
// predate RFC 8760 expect, and a SHA challenge with qop auth, the default
// of RFC 8760 section 2.6.
func parseChallenge(v string) (c digestChallenge, ok bool) {
	scheme, params := DigestParams(v)
	if !strings.EqualFold(scheme, "Digest") {
		return c, false
	}
	c.algorithm = "MD5"
	if algorithm, present := params["algorithm"]; present {
		c.algorithm = strings.ToUpper(algorithm)
	}
	if _, ok := digestHashes[c.algorithm]; !ok {
		return c, false
	}
	var hasRealm, hasNonce bool
	c.realm, hasRealm = params["realm"]
	c.nonce, hasNonce = params["nonce"]
	if !hasRealm || !hasNonce {
		return c, false
	}
	c.opaque, c.hasOpaque = params["opaque"]
	qops, offered := params["qop"]
	if !offered {
		c.qop = c.algorithm != "MD5"
		return c, true
	}
	for qop := range strings.SplitSeq(qops, ",") {
		if strings.EqualFold(strings.TrimSpace(qop), "auth") {
			c.qop = true
			return c, true
		}
	}
	return c, false
}

// DigestParams splits a WWW-Authenticate, Proxy-Authenticate,
// Authorization or Proxy-Authorization value into its scheme ("Digest")
// and its parameters, keyed by lower-case name, without their quotes.
// A malformed parameter invalidates the whole list and returns nil.
func DigestParams(v string) (scheme string, params map[string]string) {
	scheme, rest := strings.TrimSpace(v), ""
	if i := strings.IndexAny(scheme, " \t"); i >= 0 {
		scheme, rest = scheme[:i], scheme[i+1:]
	}
	params = map[string]string{}
	for _, p := range splitValues(rest) {
		key, raw, found := strings.Cut(p, "=")
		key = strings.TrimSpace(key)
		value, ok := digestValue(strings.TrimSpace(raw))
		if !found || key == "" || !ok {
			return scheme, nil
		}
		params[strings.ToLower(key)] = value
	}
	return scheme, params
}

// digestValue accepts an empty value only when quoted. A backslash
// inside a quoted value escapes the next character.
func digestValue(s string) (string, bool) {
	if !strings.HasPrefix(s, `"`) {
		return s, s != "" && !strings.ContainsAny(s, " \t\"")
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return s[1:i], i == len(s)-1
		}
	}
	return "", false
}

// nc is the nonce count: each challenge is answered once.
const nc = "00000001"

// credentials writes the value of an Authorization or Proxy-Authorization
// header.
func (c digestChallenge) credentials(method, uri, user, password, cnonce string) string {
	v := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s", algorithm=%s`,
		user, c.realm, c.nonce, uri, c.response(method, uri, user, password, cnonce), c.algorithm)
	if c.hasOpaque {
		v += fmt.Sprintf(`, opaque="%s"`, c.opaque)
	}
	if c.qop {
		v += fmt.Sprintf(`, qop=auth, nc=%s, cnonce="%s"`, nc, cnonce)
	}
	return v
}

// response computes the digest response: H(HA1:nonce:HA2), or with qop
// H(HA1:nonce:nc:cnonce:auth:HA2), where H is the challenge's algorithm,
// HA1 = H(user:realm:password) and HA2 = H(method:uri).
func (c digestChallenge) response(method, uri, user, password, cnonce string) string {
	ha1 := c.h(user + ":" + c.realm + ":" + password)
	ha2 := c.h(method + ":" + uri)
	if !c.qop {
		return c.h(ha1 + ":" + c.nonce + ":" + ha2)
	}
	return c.h(strings.Join([]string{ha1, c.nonce, nc, cnonce, "auth", ha2}, ":"))
}

// h returns the hash of s in lower-case hex, with the challenge's
// algorithm.
func (c digestChallenge) h(s string) string {
	h := digestHashes[c.algorithm]()
	h.Write([]byte(s))
	return hex.EncodeToString(h.Sum(nil))
}
