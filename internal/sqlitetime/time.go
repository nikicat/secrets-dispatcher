// Package sqlitetime stores a time in a SQLite INTEGER column, as Unix
// milliseconds, so that it compares and sorts as a number.
package sqlitetime

import (
	"database/sql/driver"
	"fmt"
	"time"
)

type Time struct{ time.Time }

func (t Time) Value() (driver.Value, error) { return t.UnixMilli(), nil }

// Errors when the column holds no integer.
func (t *Time) Scan(src any) error {
	ms, ok := src.(int64)
	if !ok {
		return fmt.Errorf("scan %T as Unix milliseconds", src)
	}
	t.Time = time.UnixMilli(ms)
	return nil
}
