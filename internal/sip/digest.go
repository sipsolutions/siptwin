package sip

import (
	"crypto/md5" // #nosec G501 -- SIP digest auth (RFC 3261) requires MD5
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
)

// Authorize adds to req the digest credentials (RFC 2617, RFC 7616) that
// answer challenge, a 401 or a 407: an Authorization header for the
// WWW-Authenticate of a 401, a Proxy-Authorization header for the
// Proxy-Authenticate of a 407. Earlier credentials of that name are
// replaced.
//
// The challenge used is the first Digest one with the algorithm MD5 (or
// none) and the qop auth (or none).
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
			req.Set(to, c.credentials(req.Method(), req.RequestURI(), user, password, newCNonce()))
			return nil
		}
	}
	return fmt.Errorf("authorize: no Digest challenge with algorithm MD5 and qop auth or none in %s: %s", from, strings.Join(values, " | "))
}

// digestChallenge is one Digest challenge of a WWW-Authenticate or
// Proxy-Authenticate header.
type digestChallenge struct {
	realm, nonce string
	opaque       string
	hasOpaque    bool
	qop          bool // the challenge offers qop=auth
}

// parseChallenge reads a challenge such as
// Digest realm="x", nonce="y", algorithm=MD5, qop="auth,auth-int".
// ok is false when it is not Digest or asks for what siptwin cannot do,
// such as SHA-256.
func parseChallenge(v string) (c digestChallenge, ok bool) {
	scheme, params := DigestParams(v)
	if !strings.EqualFold(scheme, "Digest") {
		return c, false
	}
	if algorithm := params["algorithm"]; algorithm != "" && !strings.EqualFold(algorithm, "MD5") {
		return c, false
	}
	c.realm, c.nonce = params["realm"], params["nonce"]
	c.opaque, c.hasOpaque = params["opaque"]
	if qops, offered := params["qop"]; offered {
		for qop := range strings.SplitSeq(qops, ",") {
			c.qop = c.qop || strings.TrimSpace(qop) == "auth"
		}
		if !c.qop {
			return c, false // auth-int only
		}
	}
	return c, true
}

// DigestParams splits a WWW-Authenticate, Proxy-Authenticate,
// Authorization or Proxy-Authorization value into its scheme ("Digest")
// and its parameters, keyed by lower-case name, without their quotes.
func DigestParams(v string) (scheme string, params map[string]string) {
	scheme, rest, _ := strings.Cut(strings.TrimSpace(v), " ")
	params = map[string]string{}
	for _, p := range splitValues(rest) {
		key, value, _ := strings.Cut(p, "=")
		value = strings.TrimSpace(value)
		params[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSuffix(strings.TrimPrefix(value, `"`), `"`)
	}
	return scheme, params
}

// nc is the nonce count: each challenge is answered once.
const nc = "00000001"

// credentials writes the value of an Authorization or Proxy-Authorization
// header.
func (c digestChallenge) credentials(method, uri, user, password, cnonce string) string {
	v := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s", algorithm=MD5`,
		user, c.realm, c.nonce, uri, c.response(method, uri, user, password, cnonce))
	if c.hasOpaque {
		v += fmt.Sprintf(`, opaque="%s"`, c.opaque)
	}
	if c.qop {
		v += fmt.Sprintf(`, qop=auth, nc=%s, cnonce="%s"`, nc, cnonce)
	}
	return v
}

// response computes the digest response: H(HA1:nonce:HA2), or with qop
// H(HA1:nonce:nc:cnonce:auth:HA2), where H is MD5, HA1 =
// H(user:realm:password) and HA2 = H(method:uri).
func (c digestChallenge) response(method, uri, user, password, cnonce string) string {
	ha1 := md5Hex(user + ":" + c.realm + ":" + password)
	ha2 := md5Hex(method + ":" + uri)
	if !c.qop {
		return md5Hex(ha1 + ":" + c.nonce + ":" + ha2)
	}
	return md5Hex(strings.Join([]string{ha1, c.nonce, nc, cnonce, "auth", ha2}, ":"))
}

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s)) // #nosec G401 -- SIP digest auth (RFC 3261) requires MD5
	return hex.EncodeToString(sum[:])
}

// newCNonce returns a random client nonce of 16 hex digits.
func newCNonce() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}
