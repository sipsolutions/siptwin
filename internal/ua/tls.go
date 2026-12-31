package ua

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"time"
)

// tlsConfig completes base, which may be nil, for a UA: it needs a
// certificate for the connections the SUT opens, and for a SUT that asks
// for one.
func tlsConfig(base *tls.Config) (*tls.Config, error) {
	config := cmp.Or(base, &tls.Config{}).Clone()
	if len(config.Certificates) == 0 {
		cert, err := selfSigned()
		if err != nil {
			return nil, err
		}
		config.Certificates = []tls.Certificate{cert}
	}
	// By default a certificate that no CA named by the SUT issued is held
	// back. Send it, so that the SUT decides.
	config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &config.Certificates[0], nil
	}
	return config, nil
}

// selfSigned makes a certificate for a UA that was given none. Only a SUT
// that does not verify it accepts it.
func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	template := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "siptwin"},
		NotBefore: now.Add(-time.Hour), // the SUT's clock may be behind
		NotAfter:  now.Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
