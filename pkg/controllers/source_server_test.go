package controllers

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
)

// newSourceServer starts an https test server for a remote CIDR source, and makes the source HTTP
// client trust its certificate until the test ends: sources are https-only by default, so tests
// fetch the way production does. newSourceHTTPClient clones http.DefaultTransport, which is where
// the trust goes. Not for parallel tests.
func newSourceServer(t testing.TB, handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)

	transport := http.DefaultTransport.(*http.Transport)
	previous := transport.TLSClientConfig
	pool := x509.NewCertPool()
	if previous != nil && previous.RootCAs != nil {
		pool = previous.RootCAs.Clone()
	}
	pool.AddCert(server.Certificate())
	transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	t.Cleanup(func() { transport.TLSClientConfig = previous })
	return server
}
