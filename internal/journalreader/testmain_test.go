// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package journalreader

import (
	"os"
	"testing"

	"github.com/podomy/concord/internal/configdir"
)

// TestMain clears any ambient CONCORD_CONFIG_DIR so XDG-based
// test fixtures stay hermetic (see internal/configdir).
func TestMain(m *testing.M) {
	if err := os.Unsetenv(configdir.EnvVar); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}
