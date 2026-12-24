// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package store

import "database/sql"

func User(db *sql.DB, id string) (*sql.Rows, error) {
	return db.Query("SELECT * FROM users WHERE id = " + id)
}
