// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package core

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestSerialSupervision covers serial group delivery, lifecycle, bond, and
// subscriber channels: ordered one at a time, insertion order for equal
// priority, lifecycle forward plus reverse, destroy while spinning, and
// bounded channels with lost counters.
func TestSerialSupervision(t *testing.T) {
	t.Run("channel depth from QoS with drop oldest", checkSerialChannelQoS)
	t.Run("channel overflow counts lost", checkSerialChannelOverflow)
	t.Run("channel close drains then rejects", checkSerialChannelClose)
	t.Run("equal priority follows insertion order", checkSerialInsertionOrder)
	t.Run("priority orders delivery", checkSerialPriorityOrder)
	t.Run("callbacks never overlap", checkSerialOneAtATime)
	t.Run("lifecycle forward and reverse", checkSerialLifecycleOrder)
	t.Run("late attach auto activates", checkSerialLateAttach)
	t.Run("deactivation rejects work", checkSerialDeactivateRejects)
	t.Run("bond liveness and respawn", checkSerialBond)
	t.Run("destroy while spinning joins cleanly", checkSerialDestroyWhileSpinning)
	t.Run("detached spin delivers channel work", checkSerialDetachedSpin)
	t.Run("attach validation", checkSerialAttachValidation)
}

// serialOrderGuard records callback order with a mutex for race clean tests.
type serialOrderGuard struct {
	mu    sync.Mutex
	order []string
}

// serialRecord appends name to the recorded order.
func (g *serialOrderGuard) serialRecord(name string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.order = append(g.order, name)
}

// serialSnapshot returns a copy of the recorded order.
func (g *serialOrderGuard) serialSnapshot() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, len(g.order))
	copy(out, g.order)
	return out
}

// newSerialTestGroup builds an active group with the named entities attached.
// Lifecycle callbacks are nil so Configure plus Activate succeed trivially.
func newSerialTestGroup(t *testing.T, names ...SerialEntity) *SerialGroup {
	t.Helper()
	group, err := NewSerialGroup("test")
	if err != nil {
		t.Fatalf("new serial group: %v", err)
	}
	for _, entity := range names {
		err = group.Attach(entity)
		if err != nil {
			t.Fatalf("attach %q: %v", entity.Name, err)
		}
	}
	err = group.Configure()
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	err = group.Activate()
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	return group
}

// checkSerialChannelQoS pins subscriber channel depth from QoS profiles.
func checkSerialChannelQoS(t *testing.T) {
	t.Helper()
	channel, err := NewSerialChannelFromQoS[int](DefaultQoS())
	if err != nil {
		t.Fatalf("channel from default QoS: %v", err)
	}
	if channel.Depth() != int(DefaultHistoryDepth) {
		t.Fatalf("default QoS channel depth got %d want %d", channel.Depth(), DefaultHistoryDepth)
	}
	rosout, err := NewSerialChannelFromQoS[int](RosoutQoS())
	if err != nil {
		t.Fatalf("channel from rosout QoS: %v", err)
	}
	if rosout.Depth() != 1000 {
		t.Fatalf("rosout channel depth got %d want 1000", rosout.Depth())
	}
	_, err = NewSerialChannelFromQoS[int](SystemDefaultQoS())
	if err == nil {
		t.Fatal("unresolved QoS must fail channel creation")
	}
	_, err = NewSerialChannel[int](0)
	if err == nil {
		t.Fatal("zero depth must fail channel creation")
	}
	_, err = NewSerialGroup("")
	if err == nil {
		t.Fatal("empty group name must fail creation")
	}
}

// checkSerialChannelOverflow pins drop oldest with a lost counter.
func checkSerialChannelOverflow(t *testing.T) {
	t.Helper()
	channel, err := NewSerialChannel[int](2)
	if err != nil {
		t.Fatalf("new channel: %v", err)
	}
	if channel.TryPublish(1) {
		t.Fatal("first publish must not evict")
	}
	if channel.TryPublish(2) {
		t.Fatal("second publish must not evict")
	}
	if !channel.TryPublish(3) {
		t.Fatal("third publish into depth 2 must evict oldest")
	}
	if channel.Lost() != 1 {
		t.Fatalf("lost got %d want 1", channel.Lost())
	}
	first, ok := channel.Take()
	if !ok || first != 2 {
		t.Fatalf("first take got %d,%v want 2,true", first, ok)
	}
	second, ok := channel.Take()
	if !ok || second != 3 {
		t.Fatalf("second take got %d,%v want 3,true", second, ok)
	}
	_, ok = channel.Take()
	if ok {
		t.Fatal("empty take must report false")
	}
	if channel.Len() != 0 {
		t.Fatalf("drained len got %d want 0", channel.Len())
	}
}

// checkSerialChannelClose pins close drains then rejects publishes.
func checkSerialChannelClose(t *testing.T) {
	t.Helper()
	channel, err := NewSerialChannel[int](4)
	if err != nil {
		t.Fatalf("new channel: %v", err)
	}
	if channel.Closed() {
		t.Fatal("fresh channel must not report closed")
	}
	_ = channel.TryPublish(7)
	_ = channel.TryPublish(8)
	channel.Close()
	if !channel.Closed() {
		t.Fatal("closed channel must report closed")
	}
	if channel.TryPublish(9) {
		t.Fatal("publish after close must not evict")
	}
	if channel.Lost() != 0 {
		t.Fatalf("close drop must not count lost, got %d", channel.Lost())
	}
	first, ok := channel.Take()
	if !ok || first != 7 {
		t.Fatalf("drain first got %d,%v want 7,true", first, ok)
	}
	second, ok := channel.Take()
	if !ok || second != 8 {
		t.Fatalf("drain second got %d,%v want 8,true", second, ok)
	}
	_, ok = channel.Take()
	if ok {
		t.Fatal("drained closed channel must report false")
	}
}

// checkSerialInsertionOrder pins equal priority runs in attach order.
func checkSerialInsertionOrder(t *testing.T) {
	t.Helper()
	guard := &serialOrderGuard{}
	mkTake := func(name string, guard *serialOrderGuard) func() bool {
		done := false
		return func() bool {
			if done {
				return false
			}
			done = true
			guard.serialRecord(name)
			return true
		}
	}
	group := newSerialTestGroup(t,
		SerialEntity{Name: "first", Priority: 0, Take: mkTake("first", guard)},
		SerialEntity{Name: "second", Priority: 0, Take: mkTake("second", guard)},
		SerialEntity{Name: "third", Priority: 0, Take: mkTake("third", guard)},
	)
	for i := range 3 {
		if !group.SpinOnce() {
			t.Fatalf("spin %d must find work", i)
		}
	}
	if group.SpinOnce() {
		t.Fatal("drained group must report no work")
	}
	got := guard.serialSnapshot()
	want := []string{"first", "second", "third"}
	assertSerialOrder(t, got, want)
	if got := group.Order(); len(got) != 3 || got[0] != "first" || got[2] != "third" {
		t.Fatalf("introspected order got %v want insertion order", got)
	}
	group.Destroy()
}

// checkSerialPriorityOrder pins lower priority values run first.
func checkSerialPriorityOrder(t *testing.T) {
	t.Helper()
	guard := &serialOrderGuard{}
	ready := map[string]*bool{"low": new(bool), "high": new(bool), "mid": new(bool)}
	mkTake := func(name string, flag *bool, guard *serialOrderGuard) func() bool {
		return func() bool {
			if !*flag {
				return false
			}
			*flag = false
			guard.serialRecord(name)
			return true
		}
	}
	*ready["low"] = true
	*ready["high"] = true
	*ready["mid"] = true
	group := newSerialTestGroup(t,
		SerialEntity{Name: "low", Priority: 5, Take: mkTake("low", ready["low"], guard)},
		SerialEntity{Name: "high", Priority: 0, Take: mkTake("high", ready["high"], guard)},
		SerialEntity{Name: "mid", Priority: 3, Take: mkTake("mid", ready["mid"], guard)},
	)
	for i := range 3 {
		if !group.SpinOnce() {
			t.Fatalf("spin %d must find work", i)
		}
	}
	assertSerialOrder(t, guard.serialSnapshot(), []string{"high", "mid", "low"})
	group.Destroy()
}

// checkSerialOneAtATime pins concurrent spinners never overlap callbacks.
func checkSerialOneAtATime(t *testing.T) {
	t.Helper()
	var inFlight atomic.Int32
	var maxSeen atomic.Int32
	observe := func(current int32) {
		for {
			seen := maxSeen.Load()
			if current <= seen {
				return
			}
			if maxSeen.CompareAndSwap(seen, current) {
				return
			}
		}
	}
	mkTake := func() func() bool {
		return func() bool {
			current := inFlight.Add(1)
			observe(current)
			runtime.Gosched()
			inFlight.Add(-1)
			return true
		}
	}
	group := newSerialTestGroup(t,
		SerialEntity{Name: "a", Take: mkTake()},
		SerialEntity{Name: "b", Take: mkTake()},
	)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 50 {
				group.SpinOnce()
			}
		})
	}
	wg.Wait()
	if got := maxSeen.Load(); got != 1 {
		t.Fatalf("max concurrent callbacks got %d want 1", got)
	}
	group.Destroy()
}

// checkSerialLifecycleOrder pins forward configure plus activate and reverse teardown.
//
//nolint:cyclop // lifecycle test sequences configure, activate, and teardown checks in one run, splitting would obscure intent
func checkSerialLifecycleOrder(t *testing.T) {
	t.Helper()
	guard := &serialOrderGuard{}
	mkEntity := func(name string, guard *serialOrderGuard) SerialEntity {
		return SerialEntity{
			Name:       name,
			Configure:  func() error { guard.serialRecord("configure " + name); return nil },
			Activate:   func() error { guard.serialRecord("activate " + name); return nil },
			Deactivate: func() error { guard.serialRecord("deactivate " + name); return nil },
			Cleanup:    func() error { guard.serialRecord("cleanup " + name); return nil },
			Shutdown:   func() error { guard.serialRecord("shutdown " + name); return nil },
		}
	}
	group, err := NewSerialGroup("bringup")
	if err != nil {
		t.Fatalf("new group: %v", err)
	}
	for _, name := range []string{"motor_driver", "odometry_filter", "planner_server"} {
		err = group.Attach(mkEntity(name, guard))
		if err != nil {
			t.Fatalf("attach %s: %v", name, err)
		}
	}
	err = group.Activate()
	if err == nil {
		t.Fatal("activate before configure must fail")
	}
	err = group.Configure()
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	err = group.Activate()
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	assertSerialOrder(t, guard.serialSnapshot(), []string{
		"configure motor_driver", "configure odometry_filter", "configure planner_server",
		"activate motor_driver", "activate odometry_filter", "activate planner_server",
	})
	err = group.Cleanup()
	if err == nil {
		t.Fatal("cleanup while active must fail")
	}
	err = group.Deactivate()
	if err != nil {
		t.Fatalf("deactivate: %v", err)
	}
	err = group.Cleanup()
	if err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	err = group.RegisterPreshutdown(func() { guard.serialRecord("preshutdown") })
	if err != nil {
		t.Fatalf("register preshutdown: %v", err)
	}
	err = group.Shutdown()
	if err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	got := guard.serialSnapshot()
	wantTail := []string{
		"deactivate planner_server", "deactivate odometry_filter", "deactivate motor_driver",
		"cleanup planner_server", "cleanup odometry_filter", "cleanup motor_driver",
		"preshutdown",
		"shutdown planner_server", "shutdown odometry_filter", "shutdown motor_driver",
	}
	if len(got) < len(wantTail) {
		t.Fatalf("lifecycle trace too short: %v", got)
	}
	assertSerialOrder(t, got[len(got)-len(wantTail):], wantTail)
	if group.IsActive() || group.IsConfigured() {
		t.Fatal("shutdown must clear active and configured")
	}
	group.Destroy()
	checkSerialDetachCleanup(t)
}

// checkSerialLateAttach pins late entities auto configure plus activate.
func checkSerialLateAttach(t *testing.T) {
	t.Helper()
	guard := &serialOrderGuard{}
	group, err := NewSerialGroup("late")
	if err != nil {
		t.Fatalf("new group: %v", err)
	}
	err = group.Attach(SerialEntity{Name: "early"})
	if err != nil {
		t.Fatalf("attach early: %v", err)
	}
	err = group.Configure()
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	err = group.Activate()
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	lateTake := func() bool {
		guard.serialRecord("late")
		return true
	}
	err = group.Attach(SerialEntity{
		Name:      "late",
		Configure: func() error { guard.serialRecord("configure late"); return nil },
		Activate:  func() error { guard.serialRecord("activate late"); return nil },
		Take:      lateTake,
	})
	if err != nil {
		t.Fatalf("late attach: %v", err)
	}
	assertSerialOrder(t, guard.serialSnapshot(), []string{"configure late", "activate late"})
	if !group.SpinOnce() {
		t.Fatal("late entity work must run while active")
	}
	if got := guard.serialSnapshot(); got[len(got)-1] != "late" {
		t.Fatalf("late work missing, trace %v", got)
	}
	group.Destroy()
}

// checkSerialDetachCleanup pins Detach runs Deactivate plus Cleanup in order
// mirroring Attach Configure plus Activate.
func checkSerialDetachCleanup(t *testing.T) {
	t.Helper()
	guard := &serialOrderGuard{}
	mkEntity := func(name string) SerialEntity {
		return SerialEntity{
			Name:       name,
			Configure:  func() error { guard.serialRecord("configure " + name); return nil },
			Activate:   func() error { guard.serialRecord("activate " + name); return nil },
			Deactivate: func() error { guard.serialRecord("deactivate " + name); return nil },
			Cleanup:    func() error { guard.serialRecord("cleanup " + name); return nil },
		}
	}
	group, err := NewSerialGroup("detach-cleanup")
	if err != nil {
		t.Fatalf("new group: %v", err)
	}
	defer group.Destroy()
	err = group.Attach(mkEntity("worker"))
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	err = group.Configure()
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	err = group.Activate()
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	err = group.Detach("worker")
	if err != nil {
		t.Fatalf("detach: %v", err)
	}
	assertSerialOrder(t, guard.serialSnapshot(), []string{"configure worker", "activate worker", "deactivate worker", "cleanup worker"})
	if group.Len() != 0 {
		t.Fatalf("detach must remove entry, got len %d", group.Len())
	}
	quiet, err := NewSerialGroup("detach-quiet")
	if err != nil {
		t.Fatalf("new group: %v", err)
	}
	defer quiet.Destroy()
	err = quiet.Attach(mkEntity("idle"))
	if err != nil {
		t.Fatalf("attach idle: %v", err)
	}
	err = quiet.Detach("idle")
	if err != nil {
		t.Fatalf("detach without lifecycle must succeed: %v", err)
	}
	if quiet.Len() != 0 {
		t.Fatalf("quiet detach must remove entry, got len %d", quiet.Len())
	}
}

// checkSerialDeactivateRejects pins SpinOnce skips Take while inactive.
func checkSerialDeactivateRejects(t *testing.T) {
	t.Helper()
	var calls atomic.Int32
	group := newSerialTestGroup(t, SerialEntity{Name: "work", Take: func() bool {
		calls.Add(1)
		return true
	}})
	if !group.SpinOnce() {
		t.Fatal("active spin must find work")
	}
	if calls.Load() != 1 {
		t.Fatalf("take calls got %d want 1", calls.Load())
	}
	err := group.Deactivate()
	if err != nil {
		t.Fatalf("deactivate: %v", err)
	}
	if group.SpinOnce() {
		t.Fatal("inactive spin must report no work")
	}
	if calls.Load() != 1 {
		t.Fatalf("inactive spin must skip Take, calls got %d", calls.Load())
	}
	group.Destroy()
}

// checkSerialBond pins heartbeat liveness, timeouts, and respawn polling.
//
//nolint:gocognit,cyclop // bond test sequences heartbeat, timeout, and respawn checks in one run, splitting would obscure intent
func checkSerialBond(t *testing.T) {
	t.Helper()
	group, err := NewSerialGroup("bond")
	if err != nil {
		t.Fatalf("new group: %v", err)
	}
	for _, name := range []string{"nav", "planner"} {
		err = group.Attach(SerialEntity{Name: name})
		if err != nil {
			t.Fatalf("attach %s: %v", name, err)
		}
	}
	if dead := group.CheckBonds(0); len(dead) != 2 {
		t.Fatalf("no heartbeat means all dead, got %v", dead)
	}
	err = group.RecordHeartbeat("nav", 0)
	if err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	alive, err := group.BondAlive("nav", SerialBondManagerTimeoutNanos-1)
	if err != nil {
		t.Fatalf("bond alive: %v", err)
	}
	if !alive {
		t.Fatal("heartbeat must be alive just inside manager timeout")
	}
	alive, err = group.BondAlive("nav", SerialBondManagerTimeoutNanos+1)
	if err != nil {
		t.Fatalf("bond alive: %v", err)
	}
	if alive {
		t.Fatal("heartbeat must be dead just past manager timeout")
	}
	serviceAlive, err := group.BondServiceAlive("nav", SerialBondManagerTimeoutNanos+1)
	if err != nil {
		t.Fatalf("service bond alive: %v", err)
	}
	if !serviceAlive {
		t.Fatal("manager timeout must still be inside service timeout")
	}
	serviceAlive, err = group.BondServiceAlive("nav", SerialBondServiceTimeoutNanos+1)
	if err != nil {
		t.Fatalf("service bond alive: %v", err)
	}
	if serviceAlive {
		t.Fatal("heartbeat must be dead past service timeout")
	}
	dead := group.CheckBonds(SerialBondManagerTimeoutNanos + 1)
	assertSerialOrder(t, dead, []string{"nav", "planner"})
	serviceDead := group.CheckServiceBonds(SerialBondManagerTimeoutNanos + 1)
	assertSerialOrder(t, serviceDead, []string{"planner"})
	err = group.RecordHeartbeat("nav", SerialBondManagerTimeoutNanos+2)
	if err != nil {
		t.Fatalf("respawn heartbeat: %v", err)
	}
	alive, err = group.BondAlive("nav", SerialBondManagerTimeoutNanos+2)
	if err != nil {
		t.Fatalf("bond alive: %v", err)
	}
	if !alive {
		t.Fatal("fresh heartbeat must respawn liveness")
	}
	last, has, err := group.BondLastSeen("nav")
	if err != nil {
		t.Fatalf("last seen: %v", err)
	}
	if !has || last != SerialBondManagerTimeoutNanos+2 {
		t.Fatalf("last seen got %d,%v", last, has)
	}
	err = group.RecordHeartbeat("missing", 0)
	if err == nil {
		t.Fatal("heartbeat for unknown entity must fail")
	}
	_, err = group.BondAlive("missing", 0)
	if err == nil {
		t.Fatal("bond check for unknown entity must fail")
	}
	group.Destroy()
}

// checkSerialDestroyWhileSpinning pins destroy skips pending and joins cleanly.
func checkSerialDestroyWhileSpinning(t *testing.T) {
	t.Helper()
	var count atomic.Int64
	group := newSerialTestGroup(t, SerialEntity{Name: "busy", Take: func() bool {
		count.Add(1)
		return true
	}})
	stop := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		group.Spin(stop)
		close(exited)
	}()
	waitSerialCount(t, &count, 50, 5*time.Second)
	group.Destroy()
	group.Destroy()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("spin did not exit after destroy")
	}
	select {
	case <-stop:
		t.Fatal("destroy must not close the caller stop channel")
	default:
	}
	close(stop)
	frozen := count.Load()
	if group.SpinOnce() {
		t.Fatal("spin once after destroy must report no work")
	}
	if count.Load() != frozen {
		t.Fatal("destroy must skip pending callbacks")
	}
}

// checkSerialDetachedSpin pins a detached Spin thread delivers channel work in order.
func checkSerialDetachedSpin(t *testing.T) {
	t.Helper()
	group, err := NewSerialGroup("detached")
	if err != nil {
		t.Fatalf("new group: %v", err)
	}
	channel, err := NewSerialChannelFromQoS[int](DefaultQoS())
	if err != nil {
		t.Fatalf("new channel: %v", err)
	}
	var handled atomic.Int64
	var sum atomic.Int64
	err = AttachSerialChannel(group, "controller", 0, channel, func(v int) {
		handled.Add(1)
		sum.Add(int64(v))
	})
	if err != nil {
		t.Fatalf("attach channel: %v", err)
	}
	err = group.Configure()
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	err = group.Activate()
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	stop := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		group.Spin(stop)
		close(exited)
	}()
	for i := 1; i <= 10; i++ {
		_ = channel.TryPublish(i)
	}
	deadline := time.Now().Add(5 * time.Second)
	for handled.Load() < 10 {
		if time.Now().After(deadline) {
			t.Fatalf("detached spin handled %d of 10", handled.Load())
		}
		runtime.Gosched()
	}
	if sum.Load() != 55 {
		t.Fatalf("handled sum got %d want 55", sum.Load())
	}
	close(stop)
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("detached spin did not exit on stop")
	}
	group.Destroy()
}

// checkSerialAttachValidation pins attach and detach error paths.
//
//nolint:cyclop // attach test sequences validation, duplicate, and detach checks in one run, splitting would obscure intent
func checkSerialAttachValidation(t *testing.T) {
	t.Helper()
	group, err := NewSerialGroup("validate")
	if err != nil {
		t.Fatalf("new group: %v", err)
	}
	err = group.Attach(SerialEntity{})
	if err == nil {
		t.Fatal("empty entity name must fail")
	}
	err = group.Attach(SerialEntity{Name: "a"})
	if err != nil {
		t.Fatalf("attach a: %v", err)
	}
	err = group.Attach(SerialEntity{Name: "a"})
	if err == nil {
		t.Fatal("duplicate attach must fail")
	}
	err = group.Detach("missing")
	if err == nil {
		t.Fatal("detach unknown must fail")
	}
	err = group.Detach("")
	if err == nil {
		t.Fatal("detach empty must fail")
	}
	err = group.Configure()
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	failing := errors.New("boom")
	err = group.Attach(SerialEntity{Name: "bad", Configure: func() error { return fmt.Errorf("configure: %w", failing) }})
	if err == nil {
		t.Fatal("failing late configure must fail attach")
	}
	err = group.Activate()
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	err = group.Attach(SerialEntity{Name: "late-bad", Activate: func() error { return fmt.Errorf("activate: %w", failing) }})
	if err == nil {
		t.Fatal("failing late activate must fail attach")
	}
	err = group.RegisterPreshutdown(nil)
	if err == nil {
		t.Fatal("nil preshutdown must fail")
	}
	group.Destroy()
	err = group.Attach(SerialEntity{Name: "after"})
	if err == nil {
		t.Fatal("attach after destroy must fail")
	}
}

// waitSerialCount waits until count reaches want or the deadline passes.
func waitSerialCount(t *testing.T, count *atomic.Int64, want int64, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for count.Load() < want {
		if time.Now().After(deadline) {
			t.Fatalf("spin count %d did not reach %d", count.Load(), want)
		}
		runtime.Gosched()
	}
}

// assertSerialOrder asserts two name slices match exactly in order.
func assertSerialOrder(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("order len got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order got %v want %v", got, want)
		}
	}
}

// TestSerialDeactivateStopsDeliveryBeforeTeardown proves teardown
// callbacks never race delivery: once the Deactivate callback is
// entered, no Take runs again, including after Deactivate returns.
func TestSerialDeactivateStopsDeliveryBeforeTeardown(t *testing.T) {
	t.Parallel()

	var takes atomic.Int64

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	var atTeardown atomic.Int64

	group := newSerialTestGroup(t, SerialEntity{
		Name: "worker",
		Take: func() bool {
			takes.Add(1)

			return true
		},
		Deactivate: func() error {
			atTeardown.Store(takes.Load())
			once.Do(func() { close(entered) })
			<-release

			return nil
		},
	})
	defer group.Destroy()

	stop := make(chan struct{})
	spinDone := make(chan struct{})

	go func() {
		defer close(spinDone)
		group.Spin(stop)
	}()

	waitSerialCount(t, &takes, 1, 5*time.Second)

	deactivated := make(chan error, 1)

	go func() {
		deactivated <- group.Deactivate()
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatalf("serial: deactivate callback never entered")
	}

	countAtTeardown := atTeardown.Load()

	close(release)

	select {
	case err := <-deactivated:
		if err != nil {
			t.Fatalf("serial: deactivate: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("serial: deactivate never returned")
	}

	close(stop)

	select {
	case <-spinDone:
	case <-time.After(5 * time.Second):
		t.Fatalf("serial: spin never stopped")
	}

	if got := takes.Load(); got != countAtTeardown {
		t.Fatalf("serial: takes after teardown began = %d, want frozen %d", got, countAtTeardown)
	}
}

// serialCountingTake returns a Take that records each call and
// never reports work, so one SpinOnce scans every delivered entity.
func serialCountingTake(counter *atomic.Int32) func() bool {
	return func() bool {
		counter.Add(1)

		return false
	}
}

// assertSerialPartialTeardown runs one failing teardown round
// and proves restored delivery skips the torn-down entity.
func assertSerialPartialTeardown(t *testing.T, group *SerialGroup, calls map[string]*atomic.Int32, name string, run func(*SerialGroup) error) {
	t.Helper()

	if err := run(group); err == nil {
		t.Fatalf("serial: partial %s succeeded, want error", name)
	}

	if !group.IsActive() {
		t.Fatalf("serial: group inactive after failed %s, want restored delivery", name)
	}

	if group.SpinOnce() {
		t.Fatalf("serial: spin reported work from all-false takes")
	}

	if got := calls["e3"].Load(); got != 0 {
		t.Fatalf("serial: already-torn-down e3 Take ran %d times after failed %s restore, want 0", got, name)
	}

	if calls["e1"].Load() == 0 || calls["e2"].Load() == 0 {
		t.Fatalf("serial: restored delivery skipped live entities e1=%d e2=%d, want both called", calls["e1"].Load(), calls["e2"].Load())
	}
}

// TestSerialPartialTeardownKeepsTornDownExcluded proves a failed
// Deactivate (second entity in reverse order) and a failed Shutdown
// each restore group delivery without resurrecting the third
// entity, already successfully torn down in the failed round.
func TestSerialPartialTeardownKeepsTornDownExcluded(t *testing.T) {
	t.Parallel()

	boom := errors.New("serial test: teardown boom")

	cases := []struct {
		name    string
		failing func(func() bool) SerialEntity
		run     func(*SerialGroup) error
	}{
		{"deactivate", func(take func() bool) SerialEntity {
			return SerialEntity{Name: "e2", Take: take, Deactivate: func() error { return fmt.Errorf("deactivate e2: %w", boom) }}
		}, (*SerialGroup).Deactivate},
		{"shutdown", func(take func() bool) SerialEntity {
			return SerialEntity{Name: "e2", Take: take, Shutdown: func() error { return fmt.Errorf("shutdown e2: %w", boom) }}
		}, (*SerialGroup).Shutdown},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			calls := map[string]*atomic.Int32{"e1": {}, "e2": {}, "e3": {}}

			group := newSerialTestGroup(t,
				SerialEntity{Name: "e1", Take: serialCountingTake(calls["e1"])},
				tc.failing(serialCountingTake(calls["e2"])),
				SerialEntity{Name: "e3", Take: serialCountingTake(calls["e3"])},
			)
			defer group.Destroy()

			assertSerialPartialTeardown(t, group, calls, tc.name, tc.run)
		})
	}
}

// TestSerialDetachCleanupFailureKeepsEntityExcluded proves a
// Detach whose Cleanup fails restores group delivery for the
// remaining entities while the torn-down entity receives no Take.
func TestSerialDetachCleanupFailureKeepsEntityExcluded(t *testing.T) {
	t.Parallel()

	boom := errors.New("serial test: cleanup boom")
	otherCalls := &atomic.Int32{}
	workerCalls := &atomic.Int32{}

	group := newSerialTestGroup(t,
		SerialEntity{Name: "other", Take: serialCountingTake(otherCalls)},
		SerialEntity{
			Name: "worker",
			Take: serialCountingTake(workerCalls),
			Cleanup: func() error {
				return fmt.Errorf("cleanup worker: %w", boom)
			},
		},
	)
	defer group.Destroy()

	if err := group.Detach("worker"); err == nil {
		t.Fatalf("serial: detach with failing cleanup succeeded, want error")
	}

	if group.Len() != 2 {
		t.Fatalf("serial: len = %d after failed detach, want entity kept for retry", group.Len())
	}

	if !group.IsActive() {
		t.Fatalf("serial: group inactive after failed detach, want restored delivery")
	}

	if group.SpinOnce() {
		t.Fatalf("serial: spin reported work from all-false takes")
	}

	if got := workerCalls.Load(); got != 0 {
		t.Fatalf("serial: cleanup-failed worker Take ran %d times after restore, want 0", got)
	}

	if otherCalls.Load() == 0 {
		t.Fatalf("serial: restored delivery skipped remaining entity, want called")
	}
}

// serialRevivalCase describes one partial-teardown revival scenario:
// the failing second entity, an optional prepare step, the failing
// teardown run, and whether that failure restores group delivery.
type serialRevivalCase struct {
	name     string
	failing  func(func() bool) SerialEntity
	prepare  func(*SerialGroup) error
	run      func(*SerialGroup) error
	restored bool
}

// serialRevivalCases returns the Deactivate, Shutdown, and Cleanup
// revival scenarios, each failing on the second entity in reverse
// teardown order so the third entity is already torn down.
func serialRevivalCases(boom error) []serialRevivalCase {
	return []serialRevivalCase{
		{"deactivate", func(take func() bool) SerialEntity {
			return SerialEntity{Name: "e2", Take: take, Deactivate: func() error { return fmt.Errorf("deactivate e2: %w", boom) }}
		}, nil, (*SerialGroup).Deactivate, true},
		{"shutdown", func(take func() bool) SerialEntity {
			return SerialEntity{Name: "e2", Take: take, Shutdown: func() error { return fmt.Errorf("shutdown e2: %w", boom) }}
		}, nil, (*SerialGroup).Shutdown, true},
		{"cleanup", func(take func() bool) SerialEntity {
			return SerialEntity{Name: "e2", Take: take, Cleanup: func() error { return fmt.Errorf("cleanup e2: %w", boom) }}
		}, (*SerialGroup).Deactivate, (*SerialGroup).Cleanup, false},
	}
}

// TestSerialRevivalAfterPartialTeardown proves a partial teardown
// round can be revived by a successful Configure plus Activate: a
// failed Deactivate, Cleanup, or Shutdown leaves the group configured
// with the already-torn-down third entity excluded, and Configure
// (shutdown and teardown exclusion) plus Activate (deactivated
// exclusion) must clear that exclusion so Take delivers again. Before
// the fix Configure and Activate early-returned without clearing, so
// the revived entity stayed excluded forever. The pre-revival phase
// also covers retry-without-Configure: restored delivery (Deactivate
// and Shutdown cases) still skips the torn-down entity.
func TestSerialRevivalAfterPartialTeardown(t *testing.T) {
	t.Parallel()

	cases := serialRevivalCases(errors.New("serial test: teardown boom"))

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			checkSerialRevivalAfterPartialTeardown(t, tc)
		})
	}
}

// checkSerialRevivalAfterPartialTeardown runs one revival scenario:
// fail the teardown round, then Configure plus Activate must deliver
// every entity again.
func checkSerialRevivalAfterPartialTeardown(t *testing.T, tc serialRevivalCase) {
	t.Helper()

	calls := map[string]*atomic.Int32{"e1": {}, "e2": {}, "e3": {}}

	group := newSerialTestGroup(t,
		SerialEntity{Name: "e1", Take: serialCountingTake(calls["e1"])},
		tc.failing(serialCountingTake(calls["e2"])),
		SerialEntity{Name: "e3", Take: serialCountingTake(calls["e3"])},
	)
	defer group.Destroy()

	if tc.prepare != nil {
		if err := tc.prepare(group); err != nil {
			t.Fatalf("serial: prepare for %s revival: %v", tc.name, err)
		}
	}

	runSerialRevivalFailure(t, group, calls, tc)

	for _, counter := range calls {
		counter.Store(0)
	}

	if err := group.Configure(); err != nil {
		t.Fatalf("serial: revival configure after failed %s: %v", tc.name, err)
	}
	if err := group.Activate(); err != nil {
		t.Fatalf("serial: revival activate after failed %s: %v", tc.name, err)
	}

	if group.SpinOnce() {
		t.Fatalf("serial: spin reported work from all-false takes after %s revival", tc.name)
	}

	for name, counter := range calls {
		if counter.Load() == 0 {
			t.Fatalf("serial: entity %s Take never ran after %s revival, want delivered", name, tc.name)
		}
	}
}

// runSerialRevivalFailure runs the failing teardown round for one
// revival scenario and proves the pre-revival exclusion state.
func runSerialRevivalFailure(t *testing.T, group *SerialGroup, calls map[string]*atomic.Int32, tc serialRevivalCase) {
	t.Helper()

	if tc.restored {
		assertSerialPartialTeardown(t, group, calls, tc.name, tc.run)
		return
	}

	if err := tc.run(group); err == nil {
		t.Fatalf("serial: partial %s succeeded, want error", tc.name)
	}
	if group.IsActive() {
		t.Fatalf("serial: group active after failed %s, want inactive", tc.name)
	}
}

// errSerialLifecycleBoom is the induced lifecycle callback failure.
var errSerialLifecycleBoom = errors.New("serial test: lifecycle boom")

// serialLifecycleCounts counts lifecycle callback invocations for one
// fake entity and fails callbacks while their fail flag is set.
type serialLifecycleCounts struct {
	configure      atomic.Int32
	activate       atomic.Int32
	failConfigure  atomic.Bool
	failActivate   atomic.Bool
	failDeactivate atomic.Bool
	failCleanup    atomic.Bool
	failShutdown   atomic.Bool
}

// serialLifecycleSnapshot is a point in time copy of bring-up counts.
type serialLifecycleSnapshot struct {
	configure int32
	activate  int32
}

// snapshot returns the current Configure and Activate counts.
func (c *serialLifecycleCounts) snapshot() serialLifecycleSnapshot {
	return serialLifecycleSnapshot{configure: c.configure.Load(), activate: c.activate.Load()}
}

// newSerialCountingEntity builds one entity whose lifecycle callbacks
// count invocations through counts and fail while the matching fail
// flag is set.
func newSerialCountingEntity(name string, counts *serialLifecycleCounts, take func() bool) SerialEntity {
	return SerialEntity{
		Name: name,
		Configure: func() error {
			counts.configure.Add(1)

			if counts.failConfigure.Load() {
				return fmt.Errorf("configure %s: %w", name, errSerialLifecycleBoom)
			}

			return nil
		},
		Activate: func() error {
			counts.activate.Add(1)

			if counts.failActivate.Load() {
				return fmt.Errorf("activate %s: %w", name, errSerialLifecycleBoom)
			}

			return nil
		},
		Deactivate: func() error {
			if counts.failDeactivate.Load() {
				return fmt.Errorf("deactivate %s: %w", name, errSerialLifecycleBoom)
			}

			return nil
		},
		Cleanup: func() error {
			if counts.failCleanup.Load() {
				return fmt.Errorf("cleanup %s: %w", name, errSerialLifecycleBoom)
			}

			return nil
		},
		Shutdown: func() error {
			if counts.failShutdown.Load() {
				return fmt.Errorf("shutdown %s: %w", name, errSerialLifecycleBoom)
			}

			return nil
		},
		Take: take,
	}
}

// assertSerialLifecycleDelta fails unless counts moved from before by
// exactly the wanted Configure and Activate deltas.
func assertSerialLifecycleDelta(t *testing.T, name string, counts *serialLifecycleCounts, before serialLifecycleSnapshot, wantConfigure, wantActivate int32) {
	t.Helper()

	now := counts.snapshot()

	if got := now.configure - before.configure; got != wantConfigure {
		t.Fatalf("serial: %s configure delta = %d, want %d", name, got, wantConfigure)
	}

	if got := now.activate - before.activate; got != wantActivate {
		t.Fatalf("serial: %s activate delta = %d, want %d", name, got, wantActivate)
	}
}

// assertSerialTakesRun fails unless one SpinOnce called every named
// take counter at least once after resetting them.
func assertSerialTakesRun(t *testing.T, group *SerialGroup, calls map[string]*atomic.Int32) {
	t.Helper()

	for _, counter := range calls {
		counter.Store(0)
	}

	if group.SpinOnce() {
		t.Fatalf("serial: spin reported work from all-false takes")
	}

	for name, counter := range calls {
		if counter.Load() == 0 {
			t.Fatalf("serial: entity %s Take never ran, want delivered", name)
		}
	}
}

// TestSerialRevivalCallbackCounts proves revival re-runs bring-up
// callbacks only on torn-down entities: a partial Deactivate leaves
// the third entity deactivated so revival Activate re-runs it exactly
// once and healthy entities get nothing.
func TestSerialRevivalCallbackCounts(t *testing.T) {
	t.Parallel()

	t.Run("deactivate revival reruns activate only on torn down", checkSerialRevivalDeactivateCallbacks)
	t.Run("shutdown revival reruns configure only on torn down", checkSerialRevivalShutdownCallbacks)
	t.Run("detach cleanup revival reruns both on torn down", checkSerialRevivalDetachCallbacks)
	t.Run("activate revival failure keeps flag", checkSerialRevivalActivateFailureKeepsFlag)
	t.Run("configure revival failure keeps flag", checkSerialRevivalConfigureFailureKeepsFlag)
}

// newSerialCountingGroup builds an active group over named counting
// entities, returning per-name lifecycle and take counters.
func newSerialCountingGroup(t *testing.T, names ...string) (*SerialGroup, map[string]*serialLifecycleCounts, map[string]*atomic.Int32) {
	t.Helper()

	counts := make(map[string]*serialLifecycleCounts, len(names))
	calls := make(map[string]*atomic.Int32, len(names))
	entities := make([]SerialEntity, 0, len(names))

	for _, name := range names {
		counts[name] = &serialLifecycleCounts{}
		calls[name] = &atomic.Int32{}
		entities = append(entities, newSerialCountingEntity(name, counts[name], serialCountingTake(calls[name])))
	}

	return newSerialTestGroup(t, entities...), counts, calls
}

// checkSerialRevivalDeactivateCallbacks pins Activate-only revival.
func checkSerialRevivalDeactivateCallbacks(t *testing.T) {
	t.Helper()

	group, counts, calls := newSerialCountingGroup(t, "e1", "e2", "e3")
	defer group.Destroy()

	counts["e2"].failDeactivate.Store(true)

	if err := group.Deactivate(); err == nil {
		t.Fatalf("serial: partial deactivate succeeded, want error")
	}

	before := map[string]serialLifecycleSnapshot{}

	for name, counter := range counts {
		before[name] = counter.snapshot()
	}

	if err := group.Configure(); err != nil {
		t.Fatalf("serial: revival configure after partial deactivate: %v", err)
	}

	for _, name := range []string{"e1", "e2", "e3"} {
		assertSerialLifecycleDelta(t, name, counts[name], before[name], 0, 0)
	}

	if err := group.Activate(); err != nil {
		t.Fatalf("serial: revival activate after partial deactivate: %v", err)
	}

	assertSerialLifecycleDelta(t, "e1", counts["e1"], before["e1"], 0, 0)
	assertSerialLifecycleDelta(t, "e2", counts["e2"], before["e2"], 0, 0)
	assertSerialLifecycleDelta(t, "e3", counts["e3"], before["e3"], 0, 1)
	assertSerialTakesRun(t, group, calls)
}

// checkSerialRevivalShutdownCallbacks pins Configure-only revival.
func checkSerialRevivalShutdownCallbacks(t *testing.T) {
	t.Helper()

	group, counts, calls := newSerialCountingGroup(t, "e1", "e2", "e3")
	defer group.Destroy()

	counts["e2"].failShutdown.Store(true)

	if err := group.Shutdown(); err == nil {
		t.Fatalf("serial: partial shutdown succeeded, want error")
	}

	before := map[string]serialLifecycleSnapshot{}

	for name, counter := range counts {
		before[name] = counter.snapshot()
	}

	if err := group.Configure(); err != nil {
		t.Fatalf("serial: revival configure after partial shutdown: %v", err)
	}

	assertSerialLifecycleDelta(t, "e1", counts["e1"], before["e1"], 0, 0)
	assertSerialLifecycleDelta(t, "e2", counts["e2"], before["e2"], 0, 0)
	assertSerialLifecycleDelta(t, "e3", counts["e3"], before["e3"], 1, 0)

	if err := group.Activate(); err != nil {
		t.Fatalf("serial: revival activate after partial shutdown: %v", err)
	}

	assertSerialLifecycleDelta(t, "e1", counts["e1"], before["e1"], 0, 0)
	assertSerialLifecycleDelta(t, "e2", counts["e2"], before["e2"], 0, 0)
	assertSerialLifecycleDelta(t, "e3", counts["e3"], before["e3"], 1, 0)
	assertSerialTakesRun(t, group, calls)
}

// checkSerialRevivalDetachCallbacks pins a cleanup-torn-down entity
// gets both Configure and Activate revival exactly once.
func checkSerialRevivalDetachCallbacks(t *testing.T) {
	t.Helper()

	group, counts, calls := newSerialCountingGroup(t, "other", "worker")
	defer group.Destroy()

	counts["worker"].failCleanup.Store(true)

	if err := group.Detach("worker"); err == nil {
		t.Fatalf("serial: detach with failing cleanup succeeded, want error")
	}

	beforeOther := counts["other"].snapshot()
	beforeWorker := counts["worker"].snapshot()

	if err := group.Configure(); err != nil {
		t.Fatalf("serial: revival configure after failed detach: %v", err)
	}

	assertSerialLifecycleDelta(t, "other", counts["other"], beforeOther, 0, 0)
	assertSerialLifecycleDelta(t, "worker", counts["worker"], beforeWorker, 1, 0)

	if err := group.Activate(); err != nil {
		t.Fatalf("serial: revival activate after failed detach: %v", err)
	}

	assertSerialLifecycleDelta(t, "other", counts["other"], beforeOther, 0, 0)
	assertSerialLifecycleDelta(t, "worker", counts["worker"], beforeWorker, 1, 1)
	assertSerialTakesRun(t, group, calls)
}

// checkSerialRevivalActivateFailureKeepsFlag pins a failed revival
// Activate keeps the deactivated flag until a successful retry.
func checkSerialRevivalActivateFailureKeepsFlag(t *testing.T) {
	t.Helper()

	group, counts, calls := newSerialCountingGroup(t, "e1", "e2", "e3")
	defer group.Destroy()

	counts["e2"].failDeactivate.Store(true)
	counts["e3"].failActivate.Store(true)

	if err := group.Deactivate(); err == nil {
		t.Fatalf("serial: partial deactivate succeeded, want error")
	}

	before := counts["e3"].snapshot()

	if err := group.Configure(); err != nil {
		t.Fatalf("serial: revival configure: %v", err)
	}

	if err := group.Activate(); err == nil {
		t.Fatalf("serial: revival activate with failing callback succeeded, want error")
	}

	assertSerialLifecycleDelta(t, "e3", counts["e3"], before, 0, 1)

	for _, counter := range calls {
		counter.Store(0)
	}

	if group.SpinOnce() {
		t.Fatalf("serial: spin reported work from all-false takes")
	}

	if got := calls["e3"].Load(); got != 0 {
		t.Fatalf("serial: e3 Take ran %d times after failed revival activate, want still excluded", got)
	}

	counts["e3"].failActivate.Store(false)

	if err := group.Activate(); err != nil {
		t.Fatalf("serial: revival activate retry: %v", err)
	}

	assertSerialLifecycleDelta(t, "e3", counts["e3"], before, 0, 2)
	assertSerialTakesRun(t, group, calls)
}

// checkSerialRevivalConfigureFailureKeepsFlag pins a failed revival
// Configure keeps the shutdown flag until a successful retry.
func checkSerialRevivalConfigureFailureKeepsFlag(t *testing.T) {
	t.Helper()

	group, counts, calls := newSerialCountingGroup(t, "e1", "e2", "e3")
	defer group.Destroy()

	counts["e2"].failShutdown.Store(true)
	counts["e3"].failConfigure.Store(true)

	if err := group.Shutdown(); err == nil {
		t.Fatalf("serial: partial shutdown succeeded, want error")
	}

	before := counts["e3"].snapshot()

	if err := group.Configure(); err == nil {
		t.Fatalf("serial: revival configure with failing callback succeeded, want error")
	}

	assertSerialLifecycleDelta(t, "e3", counts["e3"], before, 1, 0)

	for _, counter := range calls {
		counter.Store(0)
	}

	if group.SpinOnce() {
		t.Fatalf("serial: spin reported work from all-false takes")
	}

	if got := calls["e3"].Load(); got != 0 {
		t.Fatalf("serial: e3 Take ran %d times after failed revival configure, want still excluded", got)
	}

	counts["e3"].failConfigure.Store(false)

	if err := group.Configure(); err != nil {
		t.Fatalf("serial: revival configure retry: %v", err)
	}

	assertSerialLifecycleDelta(t, "e3", counts["e3"], before, 2, 0)

	if err := group.Activate(); err != nil {
		t.Fatalf("serial: revival activate after configure retry: %v", err)
	}

	assertSerialTakesRun(t, group, calls)
}
