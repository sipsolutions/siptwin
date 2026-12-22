package sip

import (
	"crypto/md5" // #nosec G501 -- SIP digest auth (RFC 3261) requires MD5
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"strings"
)

// Authorize adds to req the digest credentials (RFC 2617, RFC 7616) that
// answer challenge, a 401 or a 407: an Authorization header for the
// WWW-Authenticate of a 401, a Proxy-Authorization header for the
// Proxy-Authenticate of a 407. They replace earlier Digest credentials of
// that name for the same realm, and leave those for other realms (RFC 3261
// section 22.3).
//
// The challenge used is the topmost Digest one siptwin supports (RFC 8760
// section 2.4): the algorithm MD5 (or none), SHA-256 or SHA-512-256, and
// the qop auth (or none).
func Authorize(req, challenge *Message, user, password string) error {
	c, to, err := answerable(challenge)
	if err != nil {
		return err
	}
	value := c.credentials(req.Method(), req.RequestURI(), user, password)
	req.setMatching(to, value, func(old string) bool {
		realm, ok := CredentialsRealm(old)
		return ok && realm == c.realm
	})
	return nil
}

// CredentialsRealm returns the realm of v, an Authorization or
// Proxy-Authorization value. ok is false unless v is Digest credentials
// with a realm, the only ones that Authorize replaces.
func CredentialsRealm(v string) (realm string, ok bool) {
	scheme, params := DigestParams(v)
	realm, ok = params["realm"]
	return realm, ok && strings.EqualFold(scheme, "Digest")
}

// AuthorizedRealm returns the realm of the challenge that Authorize
// answers in challenge, a 401 or 407. ok is false when Authorize would
// fail.
func AuthorizedRealm(challenge *Message) (realm string, ok bool) {
	c, _, err := answerable(challenge)
	return c.realm, err == nil
}

// answerable returns the challenge of a 401 or 407 that Authorize answers,
// and the header of the credentials that answer it.
func answerable(challenge *Message) (c digestChallenge, to string, err error) {
	from, to, ok := authHeaders(challenge)
	if !ok {
		return c, "", fmt.Errorf("authorize: %s is not a 401 or 407 challenge", challenge.Summary())
	}
	values := challenge.Values(from)
	if len(values) == 0 {
		return c, "", fmt.Errorf("authorize: %s has no %s header", challenge.Summary(), from)
	}
	for _, v := range values {
		if c, ok := parseChallenge(v); ok {
			return c, to, nil
		}
	}
	return c, "", fmt.Errorf("authorize: no Digest challenge with algorithm MD5, SHA-256 or SHA-512-256, and qop auth or none in %s: %s",
		from, strings.Join(values, " | "))
}

// authHeaders returns the header that carries the challenges of a 401 or
// 407, and the header of the credentials that answer them.
func authHeaders(challenge *Message) (from, to string, ok bool) {
	switch challenge.StatusCode() {
	case 401:
		return "WWW-Authenticate", "Authorization", true
	case 407:
		return "Proxy-Authenticate", "Proxy-Authorization", true
	}
	return "", "", false
}

// Challenge adds a Digest challenge to resp, a 401 or 407 that siptwin
// sends: realm, a new nonce, algorithm (MD5, SHA-256 or SHA-512-256) and
// qop auth, which RFC 8760 section 2.6 requires. The realm is written as
// a quoted string without escapes, so it cannot hold a quote, a
// backslash or a line break.
func Challenge(resp *Message, realm, algorithm string) error {
	from, _, ok := authHeaders(resp)
	if !ok {
		return fmt.Errorf("challenge: %s is not a 401 or 407", resp.Summary())
	}
	if strings.ContainsAny(realm, "\"\\\r\n") {
		return fmt.Errorf("challenge: realm %q has a quote, a backslash or a line break", realm)
	}
	algorithm = strings.ToUpper(algorithm)
	if _, ok := digestHashes[algorithm]; !ok {
		return fmt.Errorf("challenge: algorithm %q is not MD5, SHA-256 or SHA-512-256", algorithm)
	}
	resp.Add(from, fmt.Sprintf(`Digest realm="%s", nonce="%s", algorithm=%s, qop="auth"`, realm, NewID(), algorithm))
	return nil
}

// Verify succeeds if any of req's Digest credentials answer the 401 or
// 407 challenge with the given user and password. A request can carry
// credentials for several realms (RFC 3261 section 22.3).
//
// Use the URI from the credentials because forwarding can change the
// Request-URI (RFC 8760 section 2.6). Keep full credentials out of errors
// since failures appear in the log even without --verbose.
func Verify(req, challenge *Message, user, password string) error {
	from, to, ok := authHeaders(challenge)
	if !ok {
		return fmt.Errorf("%s is not a 401 or 407 challenge", challenge.Summary())
	}
	values := req.Values(to)
	if len(values) == 0 {
		return fmt.Errorf("no %s header", to)
	}
	challenges := challenge.Values(from)
	var mismatch error
	var nonces []string
	for _, v := range values {
		scheme, creds := DigestParams(v)
		if !strings.EqualFold(scheme, "Digest") {
			continue
		}
		var err error
		if nonce, present := creds["nonce"]; !present {
			err = errors.New("no nonce parameter")
		} else if offered, ok := answered(challenges, creds); ok {
			err = verify(req.Method(), creds, offered, user, password)
		} else {
			nonces = append(nonces, strconv.Quote(nonce))
			continue
		}
		if err == nil {
			return nil
		}
		// Prefer a failure for the requested user over an unrelated one.
		if mismatch == nil || creds["username"] == user {
			mismatch = err
		}
	}
	if mismatch != nil {
		return fmt.Errorf("%s: %w", to, mismatch)
	}
	if len(nonces) == 0 {
		return fmt.Errorf("%s has no Digest credentials", to)
	}
	return fmt.Errorf("%s: no challenge has the nonce %s", to, strings.Join(nonces, ", "))
}

// answered returns the challenge that creds answer: the one with their
// nonce, realm and algorithm, since a 401 or 407 may offer one nonce
// with several algorithms (RFC 8760 section 2.3). Failing that, it
// returns the first with their nonce, for verify to say what differs.
func answered(challenges []string, creds map[string]string) (offered string, ok bool) {
	for _, v := range challenges {
		_, params := DigestParams(v)
		if nonce, present := params["nonce"]; !present || nonce != creds["nonce"] {
			continue
		}
		if params["realm"] == creds["realm"] && digestAlgorithm(params) == digestAlgorithm(creds) {
			return v, true
		}
		if !ok {
			offered, ok = v, true
		}
	}
	return offered, ok
}

// verify checks the credentials creds of a request against the challenge
// offered, that has their nonce.
func verify(method string, creds map[string]string, offered, user, password string) error {
	c, ok := parseChallenge(offered)
	if !ok {
		return fmt.Errorf("the challenge %q is not one siptwin can verify", offered)
	}
	required := []string{"username", "realm", "uri", "response"}
	if c.hasOpaque {
		required = append(required, "opaque")
	}
	for _, name := range required {
		if _, ok := creds[name]; !ok {
			return fmt.Errorf("no %s parameter", name)
		}
	}
	switch algorithm := digestAlgorithm(creds); {
	case creds["username"] != user:
		return fmt.Errorf("username %q, want %q", creds["username"], user)
	case creds["realm"] != c.realm:
		return fmt.Errorf("realm %q, want %q", creds["realm"], c.realm)
	case algorithm != c.algorithm:
		return fmt.Errorf("algorithm %s, want %s", algorithm, c.algorithm)
	case c.hasOpaque && creds["opaque"] != c.opaque:
		return fmt.Errorf("opaque %q, want %q", creds["opaque"], c.opaque)
	case c.qop && !strings.EqualFold(creds["qop"], "auth"):
		return fmt.Errorf("qop %q, want auth", creds["qop"])
	case c.qop && !isNonceCount(creds["nc"]):
		return fmt.Errorf("nc %q, want 8 lower-case hex digits (RFC 3261 section 25.1)", creds["nc"])
	case c.qop && creds["cnonce"] == "":
		return errors.New("qop auth without a cnonce")
	case !c.qop && creds["qop"] != "":
		return fmt.Errorf("qop %q, but the challenge offers none", creds["qop"])
	case !strings.EqualFold(creds["response"], c.response(method, creds["uri"], user, password, creds["nc"], creds["cnonce"])):
		return fmt.Errorf("the response does not match the password of %s", user)
	}
	return nil
}

// isNonceCount reports whether nc is a nonce count: 8 lower-case hex
// digits.
func isNonceCount(nc string) bool {
	return len(nc) == 8 && strings.Trim(nc, "0123456789abcdef") == ""
}

// digestAlgorithm returns the algorithm of a challenge or of credentials,
// in upper case: MD5 when they have no algorithm parameter.
func digestAlgorithm(params map[string]string) string {
	algorithm, present := params["algorithm"]
	if !present {
		return "MD5"
	}
	return strings.ToUpper(algorithm)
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
	c.algorithm = digestAlgorithm(params)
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

// firstNC is the nonce count siptwin sends: it answers each challenge once.
const firstNC = "00000001"

// credentials writes the value of an Authorization or Proxy-Authorization
// header, with a new cnonce.
func (c digestChallenge) credentials(method, uri, user, password string) string {
	cnonce := NewID()
	v := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s", algorithm=%s`,
		user, c.realm, c.nonce, uri, c.response(method, uri, user, password, firstNC, cnonce), c.algorithm)
	if c.hasOpaque {
		v += fmt.Sprintf(`, opaque="%s"`, c.opaque)
	}
	if c.qop {
		v += fmt.Sprintf(`, qop=auth, nc=%s, cnonce="%s"`, firstNC, cnonce)
	}
	return v
}

// response computes the digest response: H(HA1:nonce:HA2), or with qop
// H(HA1:nonce:nc:cnonce:auth:HA2), where H is the challenge's algorithm,
// HA1 = H(user:realm:password) and HA2 = H(method:uri).
func (c digestChallenge) response(method, uri, user, password, nc, cnonce string) string {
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
