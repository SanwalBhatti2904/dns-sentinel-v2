package logger

import (
	"bytes"
	"strings"
	"testing"
)

func TestLoggerLevels(t *testing.T) {
	var buf bytes.Buffer
	Init("debug", &buf)

	Info("test info message")
	Debug("test debug message")
	Warn("test warn message")
	Error("test error message")

	output := buf.String()

	if !strings.Contains(output, "[INFO] test info message") {
		t.Errorf("Expected INFO message, got: %s", output)
	}
	if !strings.Contains(output, "[DEBUG] test debug message") {
		t.Errorf("Expected DEBUG message, got: %s", output)
	}
	if !strings.Contains(output, "[WARN] test warn message") {
		t.Errorf("Expected WARN message, got: %s", output)
	}
	if !strings.Contains(output, "[ERROR] test error message") {
		t.Errorf("Expected ERROR message, got: %s", output)
	}
}

func TestLoggerFiltering(t *testing.T) {
	var buf bytes.Buffer
	Init("warn", &buf)

	Info("this should not appear")
	Debug("this should not appear")
	Warn("this should appear")
	Error("this should appear")

	output := buf.String()

	if strings.Contains(output, "this should not appear") {
		t.Errorf("Expected lower level messages to be filtered, got: %s", output)
	}
	if !strings.Contains(output, "this should appear") {
		t.Errorf("Expected WARN and ERROR messages, got: %s", output)
	}
}
