package collect

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
)

// TestWholeChain covers systems that fetch a missing certificate themselves and then call the chain valid.
func TestWholeChain(t *testing.T) {
	named := func(name string) *x509.Certificate {
		return &x509.Certificate{RawSubject: []byte(name), RawSubjectPublicKeyInfo: []byte("key of " + name)}
	}
	leaf, middle, root := named("leaf"), named("middle"), named("root")
	valid := [][]*x509.Certificate{{leaf, middle, root}}
	if err := wholeChain(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf, middle}, VerifiedChains: valid}); err != nil {
		t.Error(err)
	}
	err := wholeChain(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: valid})
	if got := certificateError(err); got != "not from a recognized authority, or the chain is incomplete" {
		t.Errorf("%v: %q", err, got)
	}
}
