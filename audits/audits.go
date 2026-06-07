// Package audits provides the Managed Audit Logs client, mirroring the Node
// SDK's AuditsClient.
package audits

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/frontegg/go-sdk/authenticator"
	"github.com/frontegg/go-sdk/config"
	"github.com/frontegg/go-sdk/httpclient"
)

// Severity is an audit severity level.
type Severity string

const (
	SeverityInfo     Severity = "Info"
	SeverityMedium   Severity = "Medium"
	SeverityHigh     Severity = "High"
	SeverityCritical Severity = "Critical"
	SeverityError    Severity = "Error"
)

// SendAuditParams is the payload for SendAudit. TenantID and Severity are
// required; Fields carries any additional audit attributes.
type SendAuditParams struct {
	TenantID string
	Severity Severity
	Fields   map[string]any
}

// GetAuditsParams are the query parameters for GetAudits.
type GetAuditsParams struct {
	TenantID      string
	Filter        string
	SortBy        string
	SortDirection string
	Offset        int
	Count         int
	Filters       map[string]string
}

// GetAuditsResponse is the paginated audits result.
type GetAuditsResponse struct {
	Data  []map[string]any `json:"data"`
	Total int              `json:"total"`
}

// Client is the audits client.
type Client struct {
	cfg     config.Config
	httpRaw *http.Client
	auth    *authenticator.Authenticator
	http    *httpclient.Client
}

// Option configures a Client.
type Option func(*Client)

// WithConfig overrides the resolved service configuration.
func WithConfig(cfg config.Config) Option { return func(c *Client) { c.cfg = cfg } }

// WithHTTPClient sets the underlying *http.Client.
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) {
		if h != nil {
			c.httpRaw = h
		}
	}
}

// New returns an audits client. Call Init to authenticate.
func New(opts ...Option) *Client {
	c := &Client{cfg: config.Load()}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Init authenticates with Frontegg using the audits client ID and access key.
func (c *Client) Init(ctx context.Context, clientID, accessKey string) error {
	authOpts := []authenticator.Option{authenticator.WithConfig(c.cfg)}
	if c.httpRaw != nil {
		authOpts = append(authOpts, authenticator.WithHTTPClient(c.httpRaw))
	}
	c.auth = authenticator.New(authOpts...)
	if err := c.auth.Init(ctx, clientID, accessKey); err != nil {
		return err
	}
	hcOpts := []httpclient.Option{}
	if c.httpRaw != nil {
		hcOpts = append(hcOpts, httpclient.WithHTTPClient(c.httpRaw))
	}
	c.http = httpclient.New(c.auth, hcOpts...)
	return nil
}

// SendAudit posts a single audit entry for a tenant.
func (c *Client) SendAudit(ctx context.Context, audit SendAuditParams) error {
	body := map[string]any{}
	for k, v := range audit.Fields {
		body[k] = v
	}
	body["tenantId"] = audit.TenantID
	body["severity"] = audit.Severity

	resp, err := c.http.Post(ctx, c.cfg.AuditsService, body, map[string]string{
		"frontegg-tenant-id": audit.TenantID,
	})
	if err != nil {
		return err
	}
	return expect2xx(resp.StatusCode)
}

// GetAudits fetches a page of audits for a tenant.
func (c *Client) GetAudits(ctx context.Context, params GetAuditsParams) (*GetAuditsResponse, error) {
	q := url.Values{}
	q.Set("offset", strconv.Itoa(params.Offset))
	q.Set("count", strconv.Itoa(params.Count))
	if params.Filter != "" {
		q.Set("filter", params.Filter)
	}
	if params.SortBy != "" {
		q.Set("sortBy", params.SortBy)
	}
	if params.SortDirection != "" {
		q.Set("sortDirection", params.SortDirection)
	}
	for k, v := range params.Filters {
		q.Set(k, v)
	}

	resp, err := c.http.Get(ctx, withQuery(c.cfg.AuditsService, q), map[string]string{
		"frontegg-tenant-id": params.TenantID,
	})
	if err != nil {
		return nil, err
	}
	if err := expect2xx(resp.StatusCode); err != nil {
		return nil, err
	}
	var out GetAuditsResponse
	if err := resp.JSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetAuditsStats fetches audit statistics for a tenant.
func (c *Client) GetAuditsStats(ctx context.Context, tenantID string, filters map[string]string) (map[string]any, error) {
	q := url.Values{}
	for k, v := range filters {
		q.Set(k, v)
	}
	resp, err := c.http.Get(ctx, withQuery(c.cfg.AuditsService+"/stats", q), map[string]string{
		"frontegg-tenant-id": tenantID,
	})
	if err != nil {
		return nil, err
	}
	if err := expect2xx(resp.StatusCode); err != nil {
		return nil, err
	}
	var out map[string]any
	if err := resp.JSON(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetAuditsMetadata fetches the audits entity metadata.
func (c *Client) GetAuditsMetadata(ctx context.Context) (map[string]any, error) {
	resp, err := c.http.Get(ctx, withQuery(c.cfg.MetadataService, url.Values{"entityName": {"audits"}}), nil)
	if err != nil {
		return nil, err
	}
	if err := expect2xx(resp.StatusCode); err != nil {
		return nil, err
	}
	var out map[string]any
	if err := resp.JSON(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// SetAuditsMetadata updates the audits entity metadata. The entityName is forced
// to "audits".
func (c *Client) SetAuditsMetadata(ctx context.Context, metadata map[string]any) (map[string]any, error) {
	body := map[string]any{}
	for k, v := range metadata {
		body[k] = v
	}
	body["entityName"] = "audits"

	resp, err := c.http.Post(ctx, c.cfg.MetadataService, body, nil)
	if err != nil {
		return nil, err
	}
	if err := expect2xx(resp.StatusCode); err != nil {
		return nil, err
	}
	var out map[string]any
	if err := resp.JSON(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func withQuery(base string, q url.Values) string {
	if len(q) == 0 {
		return base
	}
	return base + "?" + q.Encode()
}

func expect2xx(status int) error {
	if status >= 200 && status < 300 {
		return nil
	}
	return fmt.Errorf("audits request failed with status %d", status)
}
