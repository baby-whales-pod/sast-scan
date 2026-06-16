package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const baseDir = "/var/www/files"

// SafeServe validates the path before serving.
func SafeServe(w http.ResponseWriter, r *http.Request) {
	filename := r.URL.Query().Get("file")
	clean := filepath.Clean(filepath.Join(baseDir, filename))
	if !strings.HasPrefix(clean, baseDir) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	data, err := os.ReadFile(clean)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Write(data)
}
