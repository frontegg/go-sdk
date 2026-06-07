// Package httpclient is an authenticated wrapper over net/http that injects the
// vendor access token on every request, mirroring the Node SDK's HttpClient.
package httpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/frontegg/go-sdk/authenticator"
)

// vendorHostHeader, when present, rewrites "api" in the base URL with the given
// vendor host, mirroring the Node SDK behaviour.
const vendorHostHeader = "frontegg-vendor-host"

// Client issues authenticated requests against Frontegg.
type Client struct {
	auth       *authenticator.Authenticator
	httpClient *http.Client
	baseURL    string
}

// Option configures a Client.
type Option func(*Client)

// WithBaseURL sets the base URL prepended to request paths.
func WithBaseURL(u string) Option {
	return func(c *Client) { c.baseURL = strings.TrimSuffix(u, "/") }
}

// WithHTTPClient sets the underlying *http.Client.
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) {
		if h != nil {
			c.httpClient = h
		}
	}
}

// New returns an authenticated HTTP client backed by the given authenticator.
func New(auth *authenticator.Authenticator, opts ...Option) *Client {
	c := &Client{auth: auth, httpClient: http.DefaultClient}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Response is a buffered HTTP response.
type Response struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

// JSON unmarshals the response body into v.
func (r *Response) JSON(v any) error { return json.Unmarshal(r.Body, v) }

func (c *Client) Get(ctx context.Context, path string, headers map[string]string) (*Response, error) {
	return c.do(ctx, http.MethodGet, path, nil, headers)
}

func (c *Client) Post(ctx context.Context, path string, body any, headers map[string]string) (*Response, error) {
	return c.do(ctx, http.MethodPost, path, body, headers)
}

func (c *Client) Put(ctx context.Context, path string, body any, headers map[string]string) (*Response, error) {
	return c.do(ctx, http.MethodPut, path, body, headers)
}

func (c *Client) Patch(ctx context.Context, path string, body any, headers map[string]string) (*Response, error) {
	return c.do(ctx, http.MethodPatch, path, body, headers)
}

func (c *Client) Delete(ctx context.Context, path string, body any, headers map[string]string) (*Response, error) {
	return c.do(ctx, http.MethodDelete, path, body, headers)
}

func (c *Client) do(ctx context.Context, method, path string, body any, headers map[string]string) (*Response, error) {
	if err := c.auth.ValidateAuthentication(ctx); err != nil {
		return nil, err
	}

	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.url(path, headers), reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("x-access-token", c.auth.AccessToken())

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return &Response{StatusCode: resp.StatusCode, Header: resp.Header, Body: data}, nil
}

// url joins the base URL and path, applying the vendor-host rewrite when the
// frontegg-vendor-host header is present.
func (c *Client) url(path string, headers map[string]string) string {
	base := c.baseURL
	if base == "" {
		return path
	}
	if vh := headers[vendorHostHeader]; vh != "" {
		base = strings.Replace(base, "api", vh, 1)
	}
	if path == "" {
		return base
	}
	if strings.HasPrefix(path, "/") {
		return base + path
	}
	return base + "/" + path
}
