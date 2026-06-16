package main

import (
	"database/sql"
)

// SafeQuery uses a parameterized query — no SQL injection.
func SafeQuery(db *sql.DB, userID string) (*sql.Rows, error) {
	return db.Query("SELECT * FROM users WHERE id = ?", userID)
}

// SafeExec uses a prepared statement.
func SafeExec(db *sql.DB, name string) error {
	stmt, err := db.Prepare("DELETE FROM users WHERE name = ?")
	if err != nil {
		return err
	}
	defer stmt.Close()
	_, err = stmt.Exec(name)
	return err
}
