package main

import "os"

// SafeCredential reads credentials from environment variables.
func SafeCredential() string {
	return os.Getenv("APP_PASSWORD")
}

// PlaceholderConfig has placeholder values that should not be flagged.
const (
	examplePassword = "your_password_here"
	placeholderKey  = "changeme"
)
