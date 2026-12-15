package main

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// appVersion comes from fnOS's TRIM_APPVER so it always matches the installed package.
var appVersion = envStr("TRIM_APPVER", "1.1.14")

// Config is assembled from the environment exported by cmd/main.
type Config struct {
	DataDir        string
	Port           int
	Bind           string
	DefaultTimeout time.Duration
	MaxTimeout     time.Duration
	MaxOutput      int
	Shell          []string
	SessionTTL     time.Duration
}

func envStr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	v, err := strconv.Atoi(strings.TrimSpace(os.Getenv(key)))
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}

func loadConfig() Config {
	shell := strings.Fields(envStr("AI_BROKER_SHELL", "/bin/bash -l"))
	if len(shell) == 0 {
		shell = []string{"/bin/sh", "-c", "exec /bin/bash -l"}
	}
	return Config{
		DataDir:        envStr("AI_BROKER_DATA", "/tmp/aibroker"),
		Port:           envInt("AI_BROKER_PORT", 3078),
		Bind:           envStr("AI_BROKER_BIND", "0.0.0.0"),
		DefaultTimeout: time.Duration(envInt("AI_BROKER_DEFAULT_TIMEOUT", 30)) * time.Second,
		MaxTimeout:     time.Duration(envInt("AI_BROKER_MAX_TIMEOUT", 300)) * time.Second,
		MaxOutput:      envInt("AI_BROKER_MAX_OUTPUT", 1<<20),
		Shell:          shell,
		SessionTTL:     12 * time.Hour,
	}
}
