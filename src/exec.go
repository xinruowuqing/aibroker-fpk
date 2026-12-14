package main

import (
	"bytes"
	"context"
	"os/exec"
	"strings"
	"time"
)

// ExecResult is shared by the REST and MCP interfaces.
type ExecResult struct {
	OK         bool   `json:"ok"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	ExitCode   int    `json:"exit_code"`
	DurationMS int64  `json:"duration_ms"`
	Note       string `json:"note,omitempty"`
}

type cappedWriter struct {
	buf bytes.Buffer
	cap int
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	n := len(p)
	remain := w.cap - w.buf.Len()
	if remain <= 0 {
		return n, nil
	}
	if len(p) > remain {
		p = p[:remain]
	}
	_, _ = w.buf.Write(p)
	return n, nil
}

func (w *cappedWriter) String() string { return w.buf.String() }

// runCommandFn is a variable so tests can inject a fake runner.
var runCommandFn = defaultRunCommand

func defaultRunCommand(ctx context.Context, command string, timeout time.Duration) ExecResult {
	start := time.Now()
	done := make(chan ExecResult, 1)

	go func() {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		cmd := exec.CommandContext(cctx, "/bin/sh", "-c", command)
		configureCommand(cmd)
		cmd.Cancel = func() error {
			terminateCommand(cmd)
			return nil
		}
		cmd.WaitDelay = 2 * time.Second
		cmd.Dir = "/root"
		cmd.Env = []string{
			"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"HOME=/root",
			"TERM=dumb",
			"LANG=C.UTF-8",
		}
		var out, errOut cappedWriter
		out.cap = 1 << 20
		errOut.cap = 1 << 20
		cmd.Stdout = &out
		cmd.Stderr = &errOut
		err := cmd.Run()
		res := ExecResult{
			Stdout: out.String(), Stderr: errOut.String(),
			DurationMS: time.Since(start).Milliseconds(),
		}
		if cctx.Err() == context.DeadlineExceeded {
			res.Note = "timeout"
			res.ExitCode = -1
			res.Stderr += "\n[命令超时，已被终止]"
		} else if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				res.ExitCode = ee.ExitCode()
			} else {
				res.ExitCode = -1
				res.Note = err.Error()
			}
		}
		res.OK = res.ExitCode == 0 && res.Note == ""
		done <- res
	}()

	select {
	case r := <-done:
		return r
	case <-time.After(timeout + 5*time.Second):
		return ExecResult{ExitCode: -1, Note: "执行器无响应", DurationMS: time.Since(start).Milliseconds()}
	}
}

func clampTimeout(seconds int, cfg Config) time.Duration {
	if seconds <= 0 {
		return cfg.DefaultTimeout
	}
	d := time.Duration(seconds) * time.Second
	if d > cfg.MaxTimeout {
		d = cfg.MaxTimeout
	}
	return d
}

func commandTooLong(command string) bool {
	return len(strings.TrimSpace(command)) == 0 || len(command) > 64*1024
}
