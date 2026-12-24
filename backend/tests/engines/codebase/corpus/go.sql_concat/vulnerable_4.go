// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package store

import "database/sql"

func User(db *sql.DB, id string) (*sql.Rows, error) {
	query := "SELECT * FROM users WHERE id = " + id
	return db.Query(query)
}
