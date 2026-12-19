// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package sandbox

import (
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

// Exactly one side wins the launch claim under contention: racing
// claimLaunched and claimAborted goroutines must produce exactly one
// winner and a terminal state matching that winner.
func TestLaunchClaimExactlyOneWinner(t *testing.T) {
	for iter := range 50 {
		checkLaunchClaimContention(t, iter)
	}
	checkLaunchClaimSequential(t)
}

// checkLaunchClaimContention races one launched claim against one
// aborted claim and requires exactly one winner, terminally.
func checkLaunchClaimContention(t *testing.T, iter int) {
	t.Helper()
	var claim launchClaim
	var wg sync.WaitGroup
	results := make(chan bool, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		results <- claim.claimLaunched()
	}()
	go func() {
		defer wg.Done()
		results <- claim.claimAborted()
	}()
	wg.Wait()
	close(results)
	winners := 0
	for won := range results {
		if won {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("iter %d: claim winners = %d, want exactly 1", iter, winners)
	}
	// Terminal: neither claim can win again.
	if claim.claimLaunched() || claim.claimAborted() {
		t.Fatalf("iter %d: terminal claim won again, state = %d", iter, claim.state.Load())
	}
	state := claim.state.Load()
	if state != launchLaunched && state != launchAborted {
		t.Fatalf("iter %d: state = %d, want launched(%d) or aborted(%d)", iter, state, launchLaunched, launchAborted)
	}
}

// checkLaunchClaimSequential pins claim ordering: aborted first
// blocks launched (the watcher-won race exchangeConfig must lose),
// and launched first blocks aborted (the cancel-after-start race
// the watcher must lose).
func checkLaunchClaimSequential(t *testing.T) {
	t.Helper()
	var abortedFirst launchClaim
	if !abortedFirst.claimAborted() {
		t.Fatal("first aborted claim must win")
	}
	if abortedFirst.claimLaunched() {
		t.Fatal("launched claim must lose after aborted won")
	}
	var launchedFirst launchClaim
	if !launchedFirst.claimLaunched() {
		t.Fatal("first launched claim must win")
	}
	if launchedFirst.claimAborted() {
		t.Fatal("aborted claim must lose after launched won")
	}
}

// validateDenyNetwork fails closed when the host namespace is unknown
// or unchanged, and passes only on a provably different namespace.
func TestValidateDenyNetwork(t *testing.T) {
	if err := validateDenyNetwork(0, 12345); err == nil {
		t.Fatal("unknown host namespace must refuse a DenyNetwork launch")
	}
	if err := validateDenyNetwork(12345, 12345); err == nil {
		t.Fatal("shared host namespace must refuse a DenyNetwork launch")
	}
	if err := validateDenyNetwork(12345, 67890); err != nil {
		t.Fatalf("different namespace must pass: %v", err)
	}
}

// checkDenyNetwork against this process's real namespace: recording
// our own inode as the host inode must refuse, and no denial passes.
func TestCheckDenyNetwork(t *testing.T) {
	current, err := netNSInode()
	if err != nil {
		t.Fatalf("netNSInode: %v", err)
	}
	if current == 0 {
		t.Fatal("netNSInode returned 0")
	}
	sharing := initConfig{DenyNetwork: true, HostNetNSInode: current}
	if err := checkDenyNetwork(sharing); err == nil {
		t.Fatal("DenyNetwork sharing the current namespace must fail")
	}
	denied := initConfig{DenyNetwork: true, HostNetNSInode: current + 1}
	if err := checkDenyNetwork(denied); err != nil {
		t.Fatalf("DenyNetwork in another namespace must pass: %v", err)
	}
	if err := checkDenyNetwork(initConfig{}); err != nil {
		t.Fatalf("no denial requested must pass: %v", err)
	}
}

// A lease delete failure must not mask a clean payload reap in Wait:
// the outcome stays the payload exit, and the lease is retained so
// Destroy can retry the removal once the leaf drains.
func TestWaitLeaseDeleteDoesNotMaskCleanExit(t *testing.T) {
	leaf := t.TempDir()
	stuck := filepath.Join(leaf, "stubborn")
	err := os.WriteFile(stuck, []byte("x"), 0o600)
	if err != nil {
		t.Fatalf("write stubborn file: %v", err)
	}

	cmd := exec.CommandContext(t.Context(), "/bin/true")
	err = cmd.Start()
	if err != nil {
		t.Fatalf("start true: %v", err)
	}
	impl := &impl{
		cmd:        cmd,
		lease:      &cgroupLease{path: leaf},
		accounting: AccountingCgroups,
		state:      stateRunning,
		waitDone:   make(chan struct{}),
	}

	status, err := impl.Wait()
	if err != nil {
		t.Fatalf("wait masked clean exit with lease error: %v", err)
	}
	if status.Code != 0 {
		t.Fatalf("status code = %d, want 0", status.Code)
	}
	if impl.lease == nil {
		t.Fatal("failed lease delete must retain the lease for Destroy retry")
	}

	// Once the leaf drains, the retained delete succeeds and clears.
	err = os.Remove(stuck)
	if err != nil {
		t.Fatalf("remove stubborn file: %v", err)
	}
	err = impl.deleteLeaseRetaining(impl.lease)
	if err != nil {
		t.Fatalf("retained lease delete: %v", err)
	}
	if impl.lease != nil {
		t.Fatal("successful retained delete must clear the lease")
	}
}
