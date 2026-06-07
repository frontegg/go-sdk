// Package events provides the Events client, mirroring the Node SDK's
// EventsClient.
package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/frontegg/go-sdk/authenticator"
	"github.com/frontegg/go-sdk/config"
	"github.com/frontegg/go-sdk/httpclient"
)

// Validation errors, mirroring the Node exceptions.
var (
	ErrNoEventKey = errors.New("event key is required")
	ErrNoData     = errors.New("event data with title and description is required")
)

// EmailConfig configures the email channel.
type EmailConfig struct {
	From    string `json:"from,omitempty"`
	HTML    string `json:"html,omitempty"`
	Subject string `json:"subject,omitempty"`
}

// SlackConfig configures the Slack channel.
type SlackConfig struct {
	Emails             []string       `json:"emails,omitempty"`
	SlackMessageConfig map[string]any `json:"slackMessageConfig,omitempty"`
}

// ChannelConfiguration configures notification channels.
type ChannelConfiguration struct {
	Email *EmailConfig `json:"email,omitempty"`
	Slack *SlackConfig `json:"slack,omitempty"`
}

// EventProperties is the event payload. Title and Description are required;
// Extra carries any additional properties.
type EventProperties struct {
	Title       string
	Description string
	Extra       map[string]any
}

// MarshalJSON merges Extra with Title/Description.
func (p EventProperties) MarshalJSON() ([]byte, error) {
	m := map[string]any{}
	for k, v := range p.Extra {
		m[k] = v
	}
	m["title"] = p.Title
	m["description"] = p.Description
	return json.Marshal(m)
}

// EventTrigger is the event to send.
type EventTrigger struct {
	EventKey             string                `json:"eventKey"`
	Data                 EventProperties       `json:"data"`
	ChannelConfiguration *ChannelConfiguration `json:"channelConfiguration,omitempty"`
}

// ChannelStatus is the delivery status for a single channel.
type ChannelStatus struct {
	Status        string         `json:"status"`
	ErrorMetadata map[string]any `json:"errorMetadata"`
}

// EventStatus is the delivery status of a triggered event.
type EventStatus struct {
	EventKey string                   `json:"eventKey"`
	EventID  string                   `json:"eventId"`
	Channels map[string]ChannelStatus `json:"channels"`
}

// Client is the events client.
type Client struct {
	cfg    config.Config
	auth   *authenticator.Authenticator
	http   *httpclient.Client
	hcOpts []httpclient.Option
}

// New returns an events client backed by an already-initialised authenticator.
func New(auth *authenticator.Authenticator, opts ...Option) *Client {
	c := &Client{cfg: config.Load(), auth: auth}
	for _, o := range opts {
		o(c)
	}
	c.http = httpclient.New(auth, c.hcOpts...)
	return c
}

// Option configures a Client.
type Option func(*Client)

// WithConfig overrides the resolved service configuration.
func WithConfig(cfg config.Config) Option { return func(c *Client) { c.cfg = cfg } }

// WithHTTPClient sets the underlying *http.Client.
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) {
		if h != nil {
			c.hcOpts = append(c.hcOpts, httpclient.WithHTTPClient(h))
		}
	}
}

// Send triggers an event for a tenant and returns the new event ID.
func (c *Client) Send(ctx context.Context, tenantID string, ev EventTrigger) (string, error) {
	if err := validate(ev); err != nil {
		return "", err
	}
	resp, err := c.http.Post(ctx, c.cfg.EventService+"/resources/triggers/v3", ev, map[string]string{
		"frontegg-tenant-id": tenantID,
	})
	if err != nil {
		return "", err
	}
	if err := expect2xx(resp.StatusCode); err != nil {
		return "", err
	}
	var out struct {
		EventID string `json:"eventId"`
	}
	if err := resp.JSON(&out); err != nil {
		return "", err
	}
	return out.EventID, nil
}

// GetStatus returns the delivery status of a triggered event.
func (c *Client) GetStatus(ctx context.Context, eventID string) (*EventStatus, error) {
	resp, err := c.http.Get(ctx, fmt.Sprintf("%s/resources/triggers/v3/%s/statuses", c.cfg.EventService, eventID), nil)
	if err != nil {
		return nil, err
	}
	if err := expect2xx(resp.StatusCode); err != nil {
		return nil, err
	}
	var out EventStatus
	if err := resp.JSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func validate(ev EventTrigger) error {
	if ev.EventKey == "" {
		return ErrNoEventKey
	}
	if ev.Data.Title == "" || ev.Data.Description == "" {
		return ErrNoData
	}
	return nil
}

func expect2xx(status int) error {
	if status >= 200 && status < 300 {
		return nil
	}
	return fmt.Errorf("events request failed with status %d", status)
}
