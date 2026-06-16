package main

import "crypto/md5" //nolint

// VulnerableHash uses MD5 for a security-sensitive hash.
// gosast should flag this with GO-CRYPTO-001.
func HashPassword(password string) []byte {
	h := md5.New()
	h.Write([]byte(password))
	return h.Sum(nil)
}
