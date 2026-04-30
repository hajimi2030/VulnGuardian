package logging

import (
	"fmt"
	"os"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

type Logger struct {
	logger *zap.Logger
}

func New(level string) *Logger {
	cfg := zap.Config{
		Level:       zap.NewAtomicLevelAt(zap.InfoLevel),
		Development: false,
		Encoding:    "console",
		EncoderConfig: zapcore.EncoderConfig{
			TimeKey:        "time",
			LevelKey:       "level",
			CallerKey:      "caller",
			MessageKey:     "msg",
			LineEnding:     zapcore.DefaultLineEnding,
			EncodeLevel:    zapcore.CapitalColorLevelEncoder,
			EncodeTime:     zapcore.ISO8601TimeEncoder,
			EncodeDuration: zapcore.SecondsDurationEncoder,
			EncodeCaller:    zapcore.ShortCallerEncoder,
		},
		OutputPaths:      []string{"stdout"},
		ErrorOutputPaths: []string{"stderr"},
	}

	logger, _ := cfg.Build()
	return &Logger{logger: logger}
}

func (l *Logger) Info(msg string) {
	l.logger.Info(msg)
}

func (l *Logger) Error(msg string) {
	l.logger.Error(msg)
}

func (l *Logger) Debug(msg string) {
	l.logger.Debug(msg)
}

func (l *Logger) Warn(msg string) {
	l.logger.Warn(msg)
}

func (l *Logger) Fatal(msg string) {
	l.logger.Fatal(msg)
}

func (l *Logger) Logger() *zap.Logger {
	return l.logger
}

func PrintHeader(title string) {
	border := "════════════════════════════════════════════════════════════"
	border = border[:60]
	fmt.Println()
	fmt.Printf("\033[1;36m╔%s╗\033[0m\n", border)
	fmt.Printf("\033[1;36m║ %-58s ║\033[0m\n", title)
	fmt.Printf("\033[1;36m╚%s╝\033[0m\n", border)
	fmt.Println()
}

func PrintStep(step, msg string) {
	fmt.Printf("  \033[1;34m[%s]\033[0m %s\n", step, msg)
}

func PrintSuccess(msg string) {
	fmt.Printf("    \033[1;32m✓\033[0m %s\n", msg)
}

func PrintError(msg string) {
	fmt.Printf("    \033[1;31m✗\033[0m %s\n", msg)
}

func PrintInfo(msg string) {
	fmt.Printf("    \033[1;33m→\033[0m %s\n", msg)
}

func PrintResult(label, value string) {
	fmt.Printf("    \033[1;36m%s:\033[0m %s\n", label, value)
}

func PrintBanner() {
	fmt.Println()
	fmt.Println("\033[1;36m╔══════════════════════════════════════════════════════════════╗\033[0m")
	fmt.Println("\033[1;36m║\033[0m\033[1;37m            VulnAgent - 漏洞情报闭环修复 Agent                   \033[0m\033[1;36m║\033[0m")
	fmt.Println("\033[1;36m║\033[0m\033[1;37m   Vulnerability Intelligence Closure Agent v1.0              \033[0m\033[1;36m║\033[0m")
	fmt.Println("\033[1;36m║\033[0m\033[1;37m   Multi-Agent Collaboration for Enterprise Security            \033[0m\033[1;36m║\033[0m")
	fmt.Println("\033[1;36m╚══════════════════════════════════════════════════════════════╝\033[0m")
	fmt.Println()
}

func Sleep(ms int) {
	time.Sleep(time.Duration(ms) * time.Millisecond)
}

func Exit(msg string) {
	fmt.Printf("\n\033[1;31m[X] %s\033[0m\n", msg)
	os.Exit(1)
}
