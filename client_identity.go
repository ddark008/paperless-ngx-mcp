package main

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"os"
)

func clientFromEnv() (*Client, func(), error) {
	baseURL := os.Getenv("PAPERLESS_URL")
	if baseURL == "" {
		return nil, nil, fmt.Errorf("PAPERLESS_URL environment variable is required")
	}
	token := os.Getenv("PAPERLESS_TOKEN")
	if token == "" {
		return nil, nil, fmt.Errorf("PAPERLESS_TOKEN environment variable is required")
	}
	client := NewClient(baseURL, token)
	client.localArchive = os.Getenv("PAPERLESS_MCP_LOCAL_ARCHIVE") == "1"
	identity := os.Getenv("PAPERLESS_CLIENT_IDENTITY")
	if identity == "" {
		return client, func() {}, nil
	}
	origin, err := paperlessTLSOrigin(client.baseURL)
	if err != nil {
		return nil, nil, err
	}
	certificate, closeIdentity, err := loadKeychainIdentity(identity)
	if err != nil {
		return nil, nil, err
	}
	transport := client.useClientCertificate(origin, certificate)
	return client, func() {
		transport.CloseIdleConnections()
		closeIdentity()
	}, nil
}

func paperlessTLSOrigin(baseURL string) (*url.URL, error) {
	origin, err := url.Parse(baseURL)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" ||
		origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" {
		return nil, fmt.Errorf("PAPERLESS_URL must be an HTTPS origin when using a client identity")
	}
	return origin, nil
}

func (c *Client) useClientCertificate(origin *url.URL, certificate tls.Certificate) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.TLSClientConfig = &tls.Config{Certificates: []tls.Certificate{certificate}}
	for _, client := range []*http.Client{c.httpClient, c.longHTTPClient} {
		client.Transport = transport
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			// A client identity authenticates before the server receives HTTP headers.
			if req.URL.Scheme != origin.Scheme || req.URL.Host != origin.Host {
				return fmt.Errorf("refused Paperless redirect to another origin")
			}
			return checkRedirect(req, via)
		}
	}
	return transport
}
