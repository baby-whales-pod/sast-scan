package main

import (
	"net/http"
	"os/exec"
)

// VulnerableExec runs user input as a command — command injection.
// gosast should flag this with GO-CMD-001.
func VulnerableExec(r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	// VULN: user input passed to exec.Command
	exec.Command("sh", "-c", cmd).Run() //nolint:errcheck
}

// VulnerableExec2 uses string concatenation in CommandContext.
func VulnerableExec2(userInput string) {
	exec.Command("bash " + userInput).Run() //nolint:errcheck
}
