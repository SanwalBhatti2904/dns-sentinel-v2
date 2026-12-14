package logger

import (
	"fmt"
	"io"
	"log"
	"os"
	"time"
)

type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

var levelNames = map[Level]string{
	LevelDebug: "DEBUG",
	LevelInfo:  "INFO",
	LevelWarn:  "WARN",
	LevelError: "ERROR",
}

var Logger *log.Logger
var currentLevel Level = LevelInfo

func Init(level string, output io.Writer) {
	switch level {
	case "debug":
		currentLevel = LevelDebug
	case "info":
		currentLevel = LevelInfo
	case "warn":
		currentLevel = LevelWarn
	case "error":
		currentLevel = LevelError
	default:
		currentLevel = LevelInfo
	}

	Logger = log.New(output, "", 0)
}

func logMessage(level Level, format string, args ...interface{}) {
	if level < currentLevel {
		return
	}

	timestamp := time.Now().Format("2006-01-02 15:04:05")
	levelStr := levelNames[level]
	message := fmt.Sprintf(format, args...)

	Logger.Printf("%s [%s] %s", timestamp, levelStr, message)
}

func Debug(format string, args ...interface{}) {
	logMessage(LevelDebug, format, args...)
}

func Info(format string, args ...interface{}) {
	logMessage(LevelInfo, format, args...)
}

func Warn(format string, args ...interface{}) {
	logMessage(LevelWarn, format, args...)
}

func Error(format string, args ...interface{}) {
	logMessage(LevelError, format, args...)
}

func init() {
	Logger = log.New(os.Stdout, "", 0)
}
