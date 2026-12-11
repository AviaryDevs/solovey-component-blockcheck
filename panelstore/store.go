// Package panelstore persists BlockCheck catalog and history in the Panel's
// admitted SQLite database. The caller supplies connections and settings access.
package panelstore

import "gorm.io/gorm"

// Settings binds the Panel's settings store and SQLite writer reservation.
// Operations receive the same transaction as the feature table writes.
type Settings interface {
	Read(tx *gorm.DB, key string) (value string, present bool, err error)
	Write(tx *gorm.DB, key string, value string) error
	Delete(tx *gorm.DB, keys ...string) error
	ReserveWrite(tx *gorm.DB) error
}

// Store holds the feature's catalog and history persistence operations.
type Store struct {
	settings Settings
}

// New binds feature persistence to the consumer's settings operations.
func New(settings Settings) Store {
	return Store{settings: settings}
}
