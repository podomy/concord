// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package kvstore

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/podomy/concord/internal/configdir"
)

// openTimeout bounds how long bolt.Open waits for the file lock before
// failing, so a second process holding the database fails this open in
// seconds instead of blocking forever on the default no-timeout wait.
const openTimeout = 10 * time.Second

// boltOptions returns the shared open options for every bbolt open.
func boltOptions() *bolt.Options {
	return &bolt.Options{Timeout: openTimeout}
}

// KVStore wraps a bbolt database and provides access to the underlying DB.
type KVStore struct {
	mu sync.Mutex
	db *bolt.DB
	// closeOnce makes Close idempotent: only the first call closes.
	closeOnce sync.Once
	// closed records that Close ran. DB must not be used after Close;
	// callers must quiesce all View and Update calls before closing
	// because concurrent database use during Close is not safe.
	closed bool
}

// openDB opens or creates the bbolt database at the auto-determined path.
func openDB() (*bolt.DB, error) {
	root, err := configdir.Dir()
	if err != nil {
		return nil, fmt.Errorf("get user config directory: %w", err)
	}

	appDir := root
	err = os.MkdirAll(appDir, 0o700)
	if err != nil {
		return nil, fmt.Errorf("create config directory: %w", err)
	}

	db, err := bolt.Open(filepath.Join(appDir, "bbolt.db"), 0o600, boltOptions())
	if err != nil {
		return nil, fmt.Errorf("open state database: %w", err)
	}

	return db, nil
}

// OpenDBPath opens a bbolt database at the provided path, creating the
// parent directory with mode 0700 when missing.
// The caller is responsible for closing the returned store.
func OpenDBPath(path string) (*KVStore, error) {
	parent := filepath.Dir(path)
	err := os.MkdirAll(parent, 0o700)
	if err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}
	db, err := bolt.Open(path, 0o600, boltOptions())
	if err != nil {
		return nil, fmt.Errorf("open state database: %w", err)
	}

	return &KVStore{db: db}, nil
}

// Open opens the bbolt database at the auto-determined path.
// The caller is responsible for calling Close when done.
func Open() (*KVStore, error) {
	db, err := openDB()
	if err != nil {
		return nil, fmt.Errorf("open state database: %w", err)
	}

	return &KVStore{db: db}, nil
}

// isClosed reports whether Close ran. The early check keeps repeat
// closes cheap; closeOnce below guarantees exactly one close.
func (s *KVStore) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// Close closes the bbolt database. It is idempotent: only the first call
// closes, later calls return nil. Callers must quiesce all DB use before
// Close; concurrent View or Update during Close is not safe. DB stays
// valid until the first Close returns.
func (s *KVStore) Close() error {
	if s.isClosed() {
		return nil
	}
	var err error
	s.closeOnce.Do(func() {
		cerr := s.db.Close()
		if cerr != nil {
			err = fmt.Errorf("close bbolt store: %w", cerr)
		}
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
	})
	return err
}

// DB returns the underlying bbolt database for direct use.
// The caller must not close the returned DB; use Close instead. The DB
// must not be used after Close; concurrent use with Close is not safe.
func (s *KVStore) DB() *bolt.DB {
	return s.db
}
