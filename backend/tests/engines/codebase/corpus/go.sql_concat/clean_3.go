// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package store

import (
	"database/sql"
	"fmt"
)

func All(db *sql.DB) (*sql.Rows, error) {
	return db.Query(fmt.Sprintf("SELECT * FROM %s ORDER BY id", "users"))
}
