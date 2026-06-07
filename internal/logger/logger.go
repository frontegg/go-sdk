// Package logger provides the SDK's pluggable logger, backed by log/slog.
// It replaces the Node SDK's winston-based logger.
package logger

import (
	"log/slog"
	"os"
)

// Logger is the minimal logging surface used across the SDK. *slog.Logger
// satisfies a superset of this; a thin adapter keeps the SDK decoupled from a
// concrete logger so callers can inject their own.
type Logger interface {
	Info(msg string, args ...any)
	Error(msg string, args ...any)
	Debug(msg string, args ...any)
}

type slogAdapter struct{ l *slog.Logger }

func (s slogAdapter) Info(msg string, args ...any)  { s.l.Info(msg, args...) }
func (s slogAdapter) Error(msg string, args ...any) { s.l.Error(msg, args...) }
func (s slogAdapter) Debug(msg string, args ...any) { s.l.Debug(msg, args...) }

// New wraps a *slog.Logger as a Logger.
func New(l *slog.Logger) Logger { return slogAdapter{l: l} }

var defaultLogger Logger = New(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
	Level: slog.LevelInfo,
})))

// Default returns the package-level logger.
func Default() Logger { return defaultLogger }

// SetDefault replaces the package-level logger. Passing nil is a no-op.
func SetDefault(l Logger) {
	if l != nil {
		defaultLogger = l
	}
}
