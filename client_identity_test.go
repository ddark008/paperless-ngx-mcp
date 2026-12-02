package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestClientIdentityTLS(t *testing.T) {
	var outsideRequests atomic.Int32
	outside := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		outsideRequests.Add(1)
	}))
	defer outside.Close()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) != 1 || r.Header.Get("Authorization") != "Token test" {
			http.Error(w, "missing client authentication", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, outside.URL, http.StatusTemporaryRedirect)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	server.StartTLS()
	defer server.Close()

	if _, err := paperlessTLSOrigin("http://example.test"); err == nil {
		t.Fatal("accepted cleartext origin")
	}
	origin, err := paperlessTLSOrigin(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient(server.URL, "test")
	transport := client.useClientCertificate(origin, server.TLS.Certificates[0])
	defer transport.CloseIdleConnections()
	transport.TLSClientConfig.RootCAs = x509.NewCertPool()
	transport.TLSClientConfig.RootCAs.AddCert(server.Certificate())

	for _, httpClient := range []*http.Client{client.httpClient, client.longHTTPClient} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL+"/ok", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Token test")
		response, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != http.StatusOK || string(body) != "ok" {
			t.Fatalf("unexpected response: %d %q %v", response.StatusCode, body, err)
		}
		req.URL.Path = "/redirect"
		_, err = httpClient.Do(req)
		if err == nil || !strings.Contains(err.Error(), "another origin") {
			t.Fatalf("cross-origin redirect was not rejected: %v", err)
		}
	}
	if outsideRequests.Load() != 0 {
		t.Fatal("redirect target received a request")
	}
}
