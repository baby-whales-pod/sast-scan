package main

import (
	"net/http"
	"os"
)

// VulnerableServe serves a user-supplied file path without sanitization.
// gosast should flag this with GO-PATH-001.
func VulnerableServe(w http.ResponseWriter, r *http.Request) {
	filename := r.URL.Query().Get("file")
	data, _ := os.ReadFile(filename) // path traversal!
	w.Write(data)
}
