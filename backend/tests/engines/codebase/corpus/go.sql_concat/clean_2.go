// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package store

import "database/sql"

func Remove(db *sql.DB, id string) error {
	_, err := db.Exec("DELETE FROM items WHERE id = $1", id)
	return err
}
