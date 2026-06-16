package main

// Exit codes for gosast.
const (
	ExitOK       = 0 // clean run, no findings at or above fail_on
	ExitFindings = 1 // findings exist at or above fail_on
	ExitError    = 2 // runtime error (parse failure, IO error, etc.)
	ExitTimeout  = 3 // context.DeadlineExceeded
	ExitBadArgs  = 4 // invalid arguments or config
)
