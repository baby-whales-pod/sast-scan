package main

import "os/exec"

// SafeExec uses an allowlist of permitted commands.
var allowed = map[string]bool{"ls": true, "pwd": true}

func SafeExec(cmd string) {
	if !allowed[cmd] {
		return
	}
	exec.Command(cmd).Run() //nolint:errcheck
}
