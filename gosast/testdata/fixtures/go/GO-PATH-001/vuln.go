package main

import (
	"net/http"
	"os"
)

// VulnerableServe passes user-supplied request path directly to os.ReadFile.
// gosast should flag this with GO-PATH-001.
func VulnerableServe(w http.ResponseWriter, r *http.Request) {
	// VULN: r.URL.Path passed inline to os.ReadFile — path traversal
	data, _ := os.ReadFile(r.URL.Query().Get("file"))
	w.Write(data)
}

// VulnerableOpen opens a file using a path from the request form.
func VulnerableOpen(r *http.Request) {
	name := r.FormValue("name")
	_ = name
	os.Open(r.URL.Path) //nolint:errcheck
}
