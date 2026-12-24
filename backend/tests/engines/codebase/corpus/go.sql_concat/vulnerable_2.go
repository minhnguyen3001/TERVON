// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package store

import (
	"database/sql"
	"fmt"
)

func ByName(db *sql.DB, name string) *sql.Row {
	return db.QueryRow(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name))
}
