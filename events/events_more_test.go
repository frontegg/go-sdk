package events

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSendServerError(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/event/resources/triggers/v3", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	})
	c := newClient(t, mux)

	_, err := c.Send(context.Background(), "t", EventTrigger{
		EventKey: "k", Data: EventProperties{Title: "T", Description: "D"},
	})
	assert.Error(t, err)
}

func TestGetStatusServerError(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/event/resources/triggers/v3/ev-x/statuses", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	c := newClient(t, mux)

	_, err := c.GetStatus(context.Background(), "ev-x")
	assert.Error(t, err)
}

func TestChannelConfigurationSerialized(t *testing.T) {
	mux := http.NewServeMux()
	var body map[string]any
	mux.HandleFunc("/event/resources/triggers/v3", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = w.Write([]byte(`{"eventId":"e1"}`))
	})
	c := newClient(t, mux)

	_, err := c.Send(context.Background(), "t", EventTrigger{
		EventKey: "k",
		Data:     EventProperties{Title: "T", Description: "D"},
		ChannelConfiguration: &ChannelConfiguration{
			Email: &EmailConfig{Subject: "Hi"},
			Slack: &SlackConfig{Emails: []string{"a@b.com"}},
		},
	})
	assert.NoError(t, err)
	cc, ok := body["channelConfiguration"].(map[string]any)
	assert.True(t, ok)
	assert.NotNil(t, cc["email"])
	assert.NotNil(t, cc["slack"])
}
