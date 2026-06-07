package logger

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNewAndLevels(t *testing.T) {
	var buf bytes.Buffer
	l := New(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	l.Info("info-msg", "k", "v")
	l.Error("error-msg")
	l.Debug("debug-msg")

	out := buf.String()
	assert.Contains(t, out, "info-msg")
	assert.Contains(t, out, "error-msg")
	assert.Contains(t, out, "debug-msg")
	assert.Contains(t, out, "k=v")
}

func TestDefaultAndSetDefault(t *testing.T) {
	original := Default()
	assert.NotNil(t, original)
	t.Cleanup(func() { SetDefault(original) })

	var buf bytes.Buffer
	custom := New(slog.New(slog.NewTextHandler(&buf, nil)))
	SetDefault(custom)
	Default().Info("hello")
	assert.True(t, strings.Contains(buf.String(), "hello"))

	// nil is a no-op: default stays the custom logger
	SetDefault(nil)
	buf.Reset()
	Default().Info("again")
	assert.Contains(t, buf.String(), "again")
}
