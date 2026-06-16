package main

// VulnerableCredential embeds a hardcoded password.
// gosast should flag this with GO-CRED-001.
const (
	password  = "super_secret_password_123"
	apiKey    = "sk-live-abcdefghijklmnop"
	authToken = "Bearer eyJhbGciOiJIUzI1NiJ9.payload.signature"
)
