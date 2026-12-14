//go:build linux

package main

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
)

func terminalUpgrader(s *Server) websocket.Upgrader {
	return websocket.Upgrader{
		ReadBufferSize:  4096,
		WriteBufferSize: 32768,
		CheckOrigin:     func(r *http.Request) bool { return s.sameOrigin(r) },
	}
}

func (s *Server) handleTerminalWS(w http.ResponseWriter, r *http.Request) {
	// Terminal is intentionally restricted to the admin session; AI tokens cannot reach it.
	sessionID := readSessionCookie(r)
	if !s.store.VerifySession(sessionID) {
		http.Error(w, "未登录或会话已过期", http.StatusUnauthorized)
		return
	}
	if !s.requireSameOrigin(w, r) {
		return
	}
	up := terminalUpgrader(s)
	conn, err := up.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	if !s.registerTerminal(sessionID, conn) {
		return
	}
	defer s.unregisterTerminal(sessionID, conn)
	monitorDone := make(chan struct{})
	defer close(monitorDone)
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-monitorDone:
				return
			case <-ticker.C:
				if !s.store.VerifySession(sessionID) {
					_ = conn.Close()
					return
				}
			}
		}
	}()
	conn.SetReadLimit(64 * 1024)

	ptmx, tty, err := openPTY()
	if err != nil {
		_ = conn.WriteJSON(map[string]string{"type": "error", "message": "无法创建 PTY: " + err.Error()})
		return
	}
	defer ptmx.Close()
	defer tty.Close()

	shell := s.cfg.Shell
	if len(shell) == 0 {
		shell = []string{"/bin/bash", "-l"}
	}
	cmd := exec.Command(shell[0], shell[1:]...)
	cmd.Dir = "/root"
	cmd.Env = append(os.Environ(), "TERM=xterm-256color", "HOME=/root", "LANG=C.UTF-8")
	cmd.Stdin = tty
	cmd.Stdout = tty
	cmd.Stderr = tty
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		_ = conn.WriteJSON(map[string]string{"type": "error", "message": "无法启动 shell: " + err.Error()})
		return
	}

	ptyDone := make(chan struct{})
	wsDone := make(chan struct{})

	go func() {
		defer close(ptyDone)
		buf := make([]byte, 32768)
		for {
			n, readErr := ptmx.Read(buf)
			if n > 0 {
				if writeErr := conn.WriteMessage(websocket.BinaryMessage, buf[:n]); writeErr != nil {
					return
				}
			}
			if readErr != nil {
				return
			}
		}
	}()

	go func() {
		defer close(wsDone)
		for {
			mt, data, readErr := conn.ReadMessage()
			if readErr != nil {
				return
			}
			if mt == websocket.BinaryMessage {
				if _, err := ptmx.Write(data); err != nil {
					return
				}
				continue
			}
			var msg struct {
				Type string `json:"type"`
				Data string `json:"data"`
				Cols int    `json:"cols"`
				Rows int    `json:"rows"`
			}
			if json.Unmarshal(data, &msg) != nil {
				continue
			}
			switch msg.Type {
			case "input":
				if msg.Data != "" {
					if _, err := ptmx.Write([]byte(msg.Data)); err != nil {
						return
					}
				}
			case "resize":
				if msg.Cols > 0 && msg.Rows > 0 {
					_ = setPTYSize(ptmx, &Winsize{Rows: uint16(msg.Rows), Cols: uint16(msg.Cols)})
				}
			}
		}
	}()

	select {
	case <-ptyDone:
	case <-wsDone:
	}

	_ = ptmx.Close()
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	}
	waitDone := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-time.After(2 * time.Second):
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		<-waitDone
	}
}
