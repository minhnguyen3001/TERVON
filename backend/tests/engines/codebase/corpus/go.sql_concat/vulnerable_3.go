// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package store

import (
	"context"
	"database/sql"
)

func Remove(ctx context.Context, tx *sql.Tx, id string) error {
	_, err := tx.ExecContext(ctx, "DELETE FROM items WHERE id = "+id)
	return err
}
