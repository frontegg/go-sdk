package events

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frontegg/go-sdk/authenticator"
	"github.com/frontegg/go-sdk/config"
)

func newClient(t *testing.T, mux *http.ServeMux) *Client {
	t.Helper()
	mux.HandleFunc("/auth/vendor", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "tok", "expiresIn": 3600})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := config.Config{AuthenticationService: srv.URL + "/auth/vendor", EventService: srv.URL + "/event"}
	auth := authenticator.New(authenticator.WithConfig(cfg), authenticator.WithHTTPClient(srv.Client()))
	require.NoError(t, auth.Init(context.Background(), "cid", "key"))
	t.Cleanup(func() { _ = auth.Shutdown(context.Background()) })
	return New(auth, WithConfig(cfg), WithHTTPClient(srv.Client()))
}

func TestSendValidationErrors(t *testing.T) {
	c := newClient(t, http.NewServeMux())
	_, err := c.Send(context.Background(), "t", EventTrigger{})
	assert.ErrorIs(t, err, ErrNoEventKey)

	_, err = c.Send(context.Background(), "t", EventTrigger{EventKey: "k", Data: EventProperties{Title: "only-title"}})
	assert.ErrorIs(t, err, ErrNoData)
}

func TestSendReturnsEventID(t *testing.T) {
	mux := http.NewServeMux()
	var gotBody map[string]any
	var gotTenant string
	mux.HandleFunc("/event/resources/triggers/v3", func(w http.ResponseWriter, r *http.Request) {
		gotTenant = r.Header.Get("frontegg-tenant-id")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_ = json.NewEncoder(w).Encode(map[string]string{"eventId": "ev-1"})
	})
	c := newClient(t, mux)

	id, err := c.Send(context.Background(), "t-9", EventTrigger{
		EventKey: "my.event",
		Data:     EventProperties{Title: "Hi", Description: "There", Extra: map[string]any{"k": "v"}},
	})
	require.NoError(t, err)
	assert.Equal(t, "ev-1", id)
	assert.Equal(t, "t-9", gotTenant)

	data := gotBody["data"].(map[string]any)
	assert.Equal(t, "Hi", data["title"])
	assert.Equal(t, "There", data["description"])
	assert.Equal(t, "v", data["k"])
}

func TestGetStatus(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/event/resources/triggers/v3/ev-1/statuses", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(EventStatus{EventID: "ev-1", EventKey: "my.event"})
	})
	c := newClient(t, mux)

	st, err := c.GetStatus(context.Background(), "ev-1")
	require.NoError(t, err)
	assert.Equal(t, "ev-1", st.EventID)
}
