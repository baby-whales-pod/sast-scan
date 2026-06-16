package main

import (
	"database/sql"
	"fmt"
)

// VulnerableQuery demonstrates SQL injection via fmt.Sprintf.
// gosast should flag this with GO-SQL-001.
func VulnerableQuery(db *sql.DB, userID string) (*sql.Rows, error) {
	// VULN: user input directly concatenated into SQL
	query := fmt.Sprintf("SELECT * FROM users WHERE id = %s", userID)
	return db.Query(query)
}

// VulnerableExec uses string concatenation in db.Exec.
func VulnerableExec(db *sql.DB, name string) error {
	_, err := db.Exec("DELETE FROM users WHERE name = '" + name + "'")
	return err
}
