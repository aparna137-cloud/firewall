package logger

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

type Logger struct {
	*slog.Logger
}

func New(logLevel string, logDirectory string) (*Logger, error) {
	if err := os.MkdirAll(logDirectory, 0750); err != nil {
		return nil, err
	}

	logFile := filepath.Join(logDirectory, "agent.log")

	file, err := os.OpenFile(
		logFile,
		os.O_CREATE|os.O_APPEND|os.O_WRONLY,
		0600,
	)
	if err != nil {
		return nil, err
	}

	var level slog.Level

	switch strings.ToLower(logLevel) {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}

	output := io.MultiWriter(os.Stdout, file)

	handler := slog.NewTextHandler(output, &slog.HandlerOptions{
		Level: level,
	})

	return &Logger{
		Logger: slog.New(handler),
	}, nil
}
