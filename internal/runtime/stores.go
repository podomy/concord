// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package runtime

import (
	"fmt"

	"github.com/podomy/concord/internal/journal"
	"github.com/podomy/concord/internal/kvstore"
)

// stores groups the runtime's persistent storage handles.
type stores struct {
	kv      *kvstore.KVStore
	journal *journal.JSONL
}

// openStores initialises the bbolt key-value store and the JSONL journal.
func openStores() (*stores, error) {
	kvStore, err := kvstore.Open()
	if err != nil {
		return nil, fmt.Errorf("load kv store: %w", err)
	}

	journalStore, err := journal.OpenJSONL()
	if err != nil {
		closeErr := kvStore.Close()
		if closeErr != nil {
			return nil, fmt.Errorf("open journal: %w; close kv store: %w", err, closeErr)
		}
		return nil, fmt.Errorf("open journal: %w", err)
	}

	return &stores{kv: kvStore, journal: journalStore}, nil
}
