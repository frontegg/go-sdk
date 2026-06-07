package httpclient

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPutPatchDelete(t *testing.T) {
	var methods []string
	c := authedAgainst(t, func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		w.WriteHeader(http.StatusOK)
	})

	_, err := c.Put(context.Background(), "/x", map[string]string{"a": "b"}, nil)
	require.NoError(t, err)
	_, err = c.Patch(context.Background(), "/x", map[string]string{"a": "b"}, nil)
	require.NoError(t, err)
	_, err = c.Delete(context.Background(), "/x", nil, nil)
	require.NoError(t, err)

	assert.Equal(t, []string{http.MethodPut, http.MethodPatch, http.MethodDelete}, methods)
}

func TestURLWithoutBase(t *testing.T) {
	c := New(nil)
	assert.Equal(t, "https://abs/path", c.url("https://abs/path", nil))
}

func TestURLNoLeadingSlash(t *testing.T) {
	c := New(nil)
	c.baseURL = "https://api.frontegg.com"
	assert.Equal(t, "https://api.frontegg.com/audits", c.url("audits", nil))
	assert.Equal(t, "https://api.frontegg.com", c.url("", nil))
}
