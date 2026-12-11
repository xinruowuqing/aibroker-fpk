//go:build !linux

package main

import "net/http"

func (s *Server) handleTerminalWS(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "terminal requires a Linux host", http.StatusNotImplemented)
}
