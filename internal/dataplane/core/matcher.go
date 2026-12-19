// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package core implements transport free matching, QoS, routing, and state
// machines for Concord.
//
// This file owns the DDS QoS profile model and the offered versus requested
// (RxO) compatibility truth table shared by the DDS backend.
// internal/dataplane/core never imports internal/dataplane: matching lives here once
// so behavior is identical by construction.
//
// The profile answers only the matching question. Runtime behavior such as
// backpressure, bounded retention, overflow drops, and deadline alerts lives
// in facade.go, retention.go, and deadline.go. Transports translate between this model and vendor structures
// at the border and must never invent their own matching rules.
package core

import (
	"fmt"
	"strings"
)

// MaxReasonLength and DefaultHistoryDepth live here in matcher.go (home); qos_types.go presets and report helpers use them from here.

// MaxReasonLength caps the joined compatibility reason string.
//
// It ports the suggested 2048 byte reason buffer from the shared DDS truth
// table into Go: Reason truncates to this many bytes.
const MaxReasonLength = 2048

// DefaultHistoryDepth is the keep last depth used when no depth is set.
//
// Depth zero means not set. CycloneDDS maps an unset keep last depth to 1;
// core normalizes to 10 before entity creation so peers converge,
// and ActualQoS exposes the resolved value.
const DefaultHistoryDepth = 10

// ResolveSystemDefaults returns p with every system default replaced by the
// concrete core default, so vendors converge before entity creation.
//
// Mapping: history system default becomes keep last; keep last with depth
// zero becomes DefaultHistoryDepth (CycloneDDS would use 1;
// core normalizes to 10 and ActualQoS exposes the resolved value);
// reliability becomes reliable; durability becomes volatile; liveliness
// becomes automatic; unspecified deadline and unspecified lease duration
// become infinite, which is the wire encoding of no constraint. Transports
// must map infinite deadline and lease to their vendor infinite and must not
// invent a separate default encoding, so core profiles interoperate after
// this call. Keep all depth is preserved verbatim but ignored. Best available
// ownership resolves to shared and a best available latency budget
// sentinel resolves to the concrete zero here; the remaining best
// available and unknown markers pass through for endpoint resolution
// and validation. Unspecified lifespan passes through untouched because
// lifespan is publisher side expiry, not an RxO promise. Presentation
// and explicit latency budget values pass through untouched as concrete
// DDS defaults. The avoidance flag is never resolved, per the actual
// getter rule.
func ResolveSystemDefaults(p QoSProfile) QoSProfile {
	out := p
	if out.History == HistorySystemDefault {
		out.History = HistoryKeepLast
	}
	if out.History == HistoryKeepLast && out.Depth == 0 {
		out.Depth = DefaultHistoryDepth
	}
	if out.Reliability == ReliabilitySystemDefault {
		out.Reliability = ReliabilityReliable
	}
	if out.Durability == DurabilitySystemDefault {
		out.Durability = DurabilityVolatile
	}
	if out.Liveliness == LivelinessSystemDefault {
		out.Liveliness = LivelinessAutomatic
	}
	if out.Ownershipqos4 == Ownershipqos4SystemDefault || out.Ownershipqos4 == Ownershipqos4BestAvailable {
		out.Ownershipqos4 = Ownershipqos4Shared
	}
	if IsBestAvailableDuration(out.LatencyBudget.Duration) {
		out.LatencyBudget.Duration = Duration{}
	}
	if out.Deadline.IsUnspecified() {
		out.Deadline = InfiniteDuration()
	}
	if out.LeaseDuration.IsUnspecified() {
		out.LeaseDuration = InfiniteDuration()
	}
	return out
}

// Validate rejects profiles that must never reach entity creation: unknown
// policies, invalid enum values, unresolved system defaults, unresolved best
// available markers including sentinel durations, keep last with depth zero,
// negative durations, and nanoseconds at or above one second.
//
// Keep all accepts any depth including zero because depth is ignored for keep
// all. Callers resolve with ResolveSystemDefaults and endpoint creation
// first; Validate enforces that order loudly instead of failing late per vendor.
// Nanosecond overflow must normalize with NewDuration before validation;
// a literal Duration with Nanoseconds >= 1e9 is malformed and rejected.
func Validate(p QoSProfile) error {
	var problems []string
	problems = append(problems, validateHistory(p)...)
	problems = append(problems, validateReliability(p)...)
	problems = append(problems, validateDurability(p)...)
	problems = append(problems, validateLiveliness(p)...)
	problems = append(problems, validateqos4Ownership(p)...)
	problems = append(problems, validatePresentation(p)...)
	problems = append(problems, validateDurations(p)...)
	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("core: invalid QoS profile: %s", strings.Join(problems, "; "))
}

// validateHistory rejects unresolved, unknown, and invalid history plus
// keep last with depth zero meaning not set.
func validateHistory(p QoSProfile) []string {
	var problems []string
	switch p.History {
	case HistoryKeepLast:
		if p.Depth == 0 {
			problems = append(problems, "history: keep last depth 0 means not set; call ResolveSystemDefaults first")
		}
	case HistoryKeepAll:
	case HistorySystemDefault:
		problems = append(problems, "history: system default is not resolved; call ResolveSystemDefaults first")
	case HistoryUnknown:
		problems = append(problems, "history: unknown policy is not supported")
	default:
		problems = append(problems, fmt.Sprintf("history: invalid policy %d", p.History))
	}
	return problems
}

// validateReliability rejects unresolved markers and invalid reliability values.
func validateReliability(p QoSProfile) []string {
	var problems []string
	switch p.Reliability {
	case ReliabilityReliable, ReliabilityBestEffort:
	case ReliabilitySystemDefault:
		problems = append(problems, "reliability: system default is not resolved; call ResolveSystemDefaults first")
	case ReliabilityBestAvailable:
		problems = append(problems, "reliability: best available is not resolved; resolve at endpoint creation first")
	case ReliabilityUnknown:
		problems = append(problems, "reliability: unknown policy is not supported")
	default:
		problems = append(problems, fmt.Sprintf("reliability: invalid policy %d", p.Reliability))
	}
	return problems
}

// validateDurability rejects unresolved markers and invalid durability values.
func validateDurability(p QoSProfile) []string {
	var problems []string
	switch p.Durability {
	case DurabilityTransientLocal, DurabilityVolatile, Durabilityqos4Transient, Durabilityqos4Persistent:
	case DurabilitySystemDefault:
		problems = append(problems, "durability: system default is not resolved; call ResolveSystemDefaults first")
	case DurabilityBestAvailable:
		problems = append(problems, "durability: best available is not resolved; resolve at endpoint creation first")
	case DurabilityUnknown:
		problems = append(problems, "durability: unknown policy is not supported")
	default:
		problems = append(problems, fmt.Sprintf("durability: invalid policy %d", p.Durability))
	}
	return problems
}

// validateqos4Ownership rejects unresolved markers and invalid ownership values.
func validateqos4Ownership(p QoSProfile) []string {
	var problems []string
	switch p.Ownershipqos4 {
	case Ownershipqos4Shared, Ownershipqos4Exclusive:
	case Ownershipqos4SystemDefault:
		problems = append(problems, "ownership: system default is not resolved; call ResolveSystemDefaults first")
	case Ownershipqos4BestAvailable:
		problems = append(problems, "ownership: best available is not resolved; resolve at endpoint creation first")
	case Ownershipqos4Unknown:
		problems = append(problems, "ownership: unknown policy is not supported")
	default:
		problems = append(problems, fmt.Sprintf("ownership: invalid policy %d", p.Ownershipqos4))
	}
	return problems
}

// validateLiveliness rejects unresolved markers and invalid liveliness values.
func validateLiveliness(p QoSProfile) []string {
	var problems []string
	switch p.Liveliness {
	case LivelinessAutomatic, LivelinessManualByTopic, Livelinessqos4ManualByParticipant:
	case LivelinessSystemDefault:
		problems = append(problems, "liveliness: system default is not resolved; call ResolveSystemDefaults first")
	case LivelinessBestAvailable:
		problems = append(problems, "liveliness: best available is not resolved; resolve at endpoint creation first")
	case LivelinessUnknown:
		problems = append(problems, "liveliness: unknown policy is not supported")
	default:
		problems = append(problems, fmt.Sprintf("liveliness: invalid policy %d", p.Liveliness))
	}
	return problems
}

// validatePresentation rejects invalid presentation access scopes.
// The zero value instance scope with both flags false is the DDS default
// and always valid; only out of range scopes fail.
func validatePresentation(p QoSProfile) []string {
	switch p.Presentation.AccessScope {
	case PresentationInstance, PresentationTopic, PresentationGroup:
		return nil
	default:
		return []string{fmt.Sprintf("presentation: invalid access scope %d", p.Presentation.AccessScope)}
	}
}

// validateDurations rejects negative seconds, nanoseconds at or above one
// second, surviving best available sentinels on deadline, lifespan, and
// lease duration, and huge finite values that would saturate to infinite.
// Saturation stays as the backstop in TotalNanoseconds, but Validate fails
// loudly so callers use InfiniteDuration explicitly instead of relying on
// saturation to masquerade as infinite.
func validateDurations(p QoSProfile) []string {
	var problems []string
	problems = append(problems, validateDurationShape(p)...)
	problems = append(problems, validateSaturatingDurations(p)...)
	return problems
}

// validateDurationShape rejects malformed seconds, nanoseconds, and
// surviving best available sentinels.
func validateDurationShape(p QoSProfile) []string {
	var problems []string
	if p.Deadline.Seconds < 0 {
		problems = append(problems, "deadline: negative seconds are malformed")
	}
	if p.Deadline.Nanoseconds >= nanosPerSecond {
		problems = append(problems, "deadline: nanoseconds >= 1e9 are malformed; normalize with NewDuration first")
	}
	if p.Lifespan.Seconds < 0 {
		problems = append(problems, "lifespan: negative seconds are malformed")
	}
	if p.Lifespan.Nanoseconds >= nanosPerSecond {
		problems = append(problems, "lifespan: nanoseconds >= 1e9 are malformed; normalize with NewDuration first")
	}
	if p.LeaseDuration.Seconds < 0 {
		problems = append(problems, "lease duration: negative seconds are malformed")
	}
	if p.LeaseDuration.Nanoseconds >= nanosPerSecond {
		problems = append(problems, "lease duration: nanoseconds >= 1e9 are malformed; normalize with NewDuration first")
	}
	if p.LatencyBudget.Duration.Seconds < 0 {
		problems = append(problems, "latency budget: negative seconds are malformed")
	}
	if p.LatencyBudget.Duration.Nanoseconds >= nanosPerSecond {
		problems = append(problems, "latency budget: nanoseconds >= 1e9 are malformed; normalize with NewDuration first")
	}
	problems = append(problems, validateSentinelDurations(p)...)
	return problems
}

// validateSentinelDurations rejects surviving best available sentinels.
func validateSentinelDurations(p QoSProfile) []string {
	var problems []string
	if IsBestAvailableDuration(p.Deadline) {
		problems = append(problems, "deadline: best available is not resolved; resolve at endpoint creation first")
	}
	if IsBestAvailableDuration(p.Lifespan) {
		problems = append(problems, "lifespan: best available is not resolved; resolve at endpoint creation first")
	}
	if IsBestAvailableDuration(p.LeaseDuration) {
		problems = append(problems, "lease duration: best available is not resolved; resolve at endpoint creation first")
	}
	if IsBestAvailableDuration(p.LatencyBudget.Duration) {
		problems = append(problems, "latency budget: best available is not resolved; resolve at endpoint creation first")
	}
	return problems
}

// validateSaturatingDurations rejects huge finite values that would saturate
// to infinite, so callers use InfiniteDuration explicitly.
func validateSaturatingDurations(p QoSProfile) []string {
	var problems []string
	if isSaturatingToInfinite(p.Deadline) {
		problems = append(problems, "deadline: huge finite duration saturates to infinite; use InfiniteDuration explicitly")
	}
	if isSaturatingToInfinite(p.Lifespan) {
		problems = append(problems, "lifespan: huge finite duration saturates to infinite; use InfiniteDuration explicitly")
	}
	if isSaturatingToInfinite(p.LeaseDuration) {
		problems = append(problems, "lease duration: huge finite duration saturates to infinite; use InfiniteDuration explicitly")
	}
	if isSaturatingToInfinite(p.LatencyBudget.Duration) {
		problems = append(problems, "latency budget: huge finite duration saturates to infinite; use InfiniteDuration explicitly")
	}
	return problems
}

// CheckCompatibility applies the shared DDS truth table to an offered
// publisher profile versus a requested subscription profile.
//
// Incompatible combinations each yield an error: best effort offered
// with reliable requested; durability offered rank below requested rank
// per volatile less than transient local less than transient less than
// persistent (DDS 1.4 section 2.2.3.4); default deadline offered with non
// default requested; requested deadline faster than offered; liveliness
// offered rank below requested rank per automatic less than manual by
// participant less than manual by topic (DDS 1.4 section 2.2.3.11);
// default lease offered with non default requested; requested lease
// shorter than offered; ownership offered not exactly equal to requested
// (DDS 1.4 section 2.2.3.9.2); presentation offered scope narrower than
// requested, or coherent or ordered requested without the offered flag
// (DDS 1.4 section 2.2.3.6); latency budget offered slower than requested
// per offered duration at most requested duration (DDS 1.4 section
// 2.2.3.8). A requested
// infinite deadline or lease means no constraint and always flows, while an
// offered infinite stays slow and is incompatible with a finite request. Latency
// compares numerically with no unspecified short-circuit: zero is the concrete
// DDS default of no extra delay, infinite requested accepts any offer, and an
// infinite offer only satisfies an infinite request. All
// other DDS combinations pass, including reliable to best effort, stronger
// durability or liveliness to weaker, equal values, and equal ownership.
// History, depth,
// lifespan, and the avoidance flag are never checked.
//
// Warn-versus-error contract: Validate is the error path for invalid enums,
// unresolved markers, and malformed durations; CheckCompatibility is the
// warn path for unresolved markers. Unresolved markers (system default,
// unknown, best available including duration sentinels, and any other non
// concrete enum value) on the RxO policies yield warnings, but only when no
// error is present, so warn never masks an error and error never becomes a
// warning. Best available sentinel durations skip the error check and warn
// instead, so unresolved profiles warn rather than error on durations.
// Lifespan sentinels stay silent by rule and are rejected loudly by Validate
// instead. Callers normally resolve with ResolveSystemDefaults and endpoint
// creation first, so a warning means something skipped that order. Callers
// should Validate before matching; CheckCompatibility still guards malformed
// deadline and lease durations loudly as errors, both negative seconds and
// nanoseconds at or above one second, so skipped validation can never flow
// silently.
// Matching never silently unmatches: errors are returned loudly and runtime
// deadline or liveliness loss uses alerts, so facades surface both. All
// entry points that create entities (CreateEndpoint, ResolveServiceQoS)
// call Validate after resolution, so invalid enums cannot reach the wire.
func CheckCompatibility(offered, requested QoSProfile) CompatibilityReport {
	report := CompatibilityReport{Compatible: true}
	checkNegativeDurations(offered, requested, &report)
	checkReliability(offered, requested, &report)
	checkDurability(offered, requested, &report)
	checkDeadline(offered, requested, &report)
	checkLiveliness(offered, requested, &report)
	checkLease(offered, requested, &report)
	checkqos4Ownership(offered, requested, &report)
	checkPresentation(offered, requested, &report)
	checkLatencyBudget(offered, requested, &report)
	if len(report.Errors) > 0 {
		report.Compatible = false
		return report
	}
	warnUnresolvedMarkers(offered, requested, &report)
	return report
}

// checkNegativeDurations records an error when either side carries a
// malformed deadline, latency budget, or lease duration: negative seconds or
// nanoseconds at or above one second. Lifespan never participates in matching
// so it is ignored here and rejected loudly by Validate instead. This guard runs
// first so skipped validation still fails loudly in matching.
func checkNegativeDurations(offered, requested QoSProfile, report *CompatibilityReport) {
	checkSaturatingDurations(offered, requested, report)
	if offered.Deadline.Seconds < 0 || requested.Deadline.Seconds < 0 {
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind:   PolicyDeadline,
			Detail: "malformed negative deadline seconds; call Validate first",
		})
	}
	if offered.Deadline.Nanoseconds >= nanosPerSecond || requested.Deadline.Nanoseconds >= nanosPerSecond {
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind:   PolicyDeadline,
			Detail: "malformed deadline nanoseconds >= 1e9; normalize with NewDuration first",
		})
	}
	if offered.LeaseDuration.Seconds < 0 || requested.LeaseDuration.Seconds < 0 {
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind:   PolicyLeaseDuration,
			Detail: "malformed negative lease duration seconds; call Validate first",
		})
	}
	if offered.LeaseDuration.Nanoseconds >= nanosPerSecond || requested.LeaseDuration.Nanoseconds >= nanosPerSecond {
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind:   PolicyLeaseDuration,
			Detail: "malformed lease duration nanoseconds >= 1e9; normalize with NewDuration first",
		})
	}
	checkLatencyBudgetShape(offered, requested, report)
}

// checkSaturatingDurations records an error when either side carries a
// duration that overflows int64: two distinct huge durations both
// collapse to MaxInt64 and would compare equal, silently passing an
// incompatible pair. InfiniteDuration itself is legitimate and exempt;
// only non-canonical saturating values fail here.
func checkSaturatingDurations(offered, requested QoSProfile, report *CompatibilityReport) {
	if isSaturatingToInfinite(offered.Deadline) || isSaturatingToInfinite(requested.Deadline) {
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind:   PolicyDeadline,
			Detail: "saturating deadline overflows int64 and compares equal to any other saturating duration; normalize with NewDuration first",
		})
	}
	if isSaturatingToInfinite(offered.LeaseDuration) || isSaturatingToInfinite(requested.LeaseDuration) {
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind:   PolicyLeaseDuration,
			Detail: "saturating lease overflows int64 and compares equal to any other saturating duration; normalize with NewDuration first",
		})
	}
	if isSaturatingToInfinite(offered.LatencyBudget.Duration) || isSaturatingToInfinite(requested.LatencyBudget.Duration) {
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind:   PolicyLatencyBudget,
			Detail: "saturating latency budget overflows int64 and compares equal to any other saturating duration; normalize with NewDuration first",
		})
	}
}

// checkLatencyBudgetShape records an error when either side carries a
// malformed latency budget duration: negative seconds or nanoseconds at or
// above one second.
func checkLatencyBudgetShape(offered, requested QoSProfile, report *CompatibilityReport) {
	if offered.LatencyBudget.Duration.Seconds < 0 || requested.LatencyBudget.Duration.Seconds < 0 {
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind:   PolicyLatencyBudget,
			Detail: "malformed negative latency budget seconds; call Validate first",
		})
	}
	if offered.LatencyBudget.Duration.Nanoseconds >= nanosPerSecond || requested.LatencyBudget.Duration.Nanoseconds >= nanosPerSecond {
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind:   PolicyLatencyBudget,
			Detail: "malformed latency budget nanoseconds >= 1e9; normalize with NewDuration first",
		})
	}
}

// checkReliability records an error when a best effort publisher meets a
// reliable subscription.
func checkReliability(offered, requested QoSProfile, report *CompatibilityReport) {
	if offered.Reliability == ReliabilityBestEffort && requested.Reliability == ReliabilityReliable {
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind:   PolicyReliability,
			Detail: "offered best_effort cannot satisfy requested reliable",
		})
	}
}

// checkDurability records an error when offered durability rank sits below
// requested rank per volatile less than transient local less than transient
// less than persistent (DDS 1.4 section 2.2.3.4). Unresolved markers on
// either side skip the error check so the pair warns instead.
func checkDurability(offered, requested QoSProfile, report *CompatibilityReport) {
	if isDurabilityMarker(offered.Durability) || isDurabilityMarker(requested.Durability) {
		return
	}
	if durabilityqos4Rank(offered.Durability) < durabilityqos4Rank(requested.Durability) {
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind:   PolicyDurability,
			Detail: "offered " + offered.Durability.String() + " is weaker than requested " + requested.Durability.String(),
		})
	}
}

// durabilityqos4Rank orders durability kinds for RxO comparison.
func durabilityqos4Rank(p DurabilityPolicy) int {
	switch p {
	case DurabilityVolatile:
		return 0
	case DurabilityTransientLocal:
		return 1
	case Durabilityqos4Transient:
		return 2
	case Durabilityqos4Persistent:
		return 3
	case DurabilitySystemDefault, DurabilityBestAvailable, DurabilityUnknown:
		return -1
	default:
		return -1
	}
}

// checkDeadline records an error when a default deadline publisher meets a
// non default request, or when the requested deadline is faster than the
// offered one. A faster publisher always satisfies a slower request. A
// requested unspecified or infinite means no constraint and always flows,
// while an offered infinite stays slow. Best available sentinels on either
// side skip the error check so the pair warns instead; the marker is checked
// before any String call so sentinel values never leak into error text.
// The early returns above guarantee requested is finite here, so the switch
// needs no second unspecified conjuncts. Malformed nanoseconds at or above
// one second fail loudly in checkNegativeDurations; lifespan never
// participates here and stays Validate's job.
func checkDeadline(offered, requested QoSProfile, report *CompatibilityReport) {
	if IsBestAvailableDuration(offered.Deadline) || IsBestAvailableDuration(requested.Deadline) {
		return
	}
	if requested.Deadline.IsUnspecified() || requested.Deadline.IsInfinite() {
		return
	}
	switch {
	case offered.Deadline.IsUnspecified():
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind:   PolicyDeadline,
			Detail: "offered default deadline cannot satisfy requested deadline " + requested.Deadline.String(),
		})
	case !offered.Deadline.IsUnspecified() &&
		requested.Deadline.Compare(offered.Deadline) < 0:
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind: PolicyDeadline,
			Detail: "requested deadline " + requested.Deadline.String() +
				" is faster than offered deadline " + offered.Deadline.String(),
		})
	default:
	}
}

// checkLiveliness records an error when offered liveliness rank sits below
// requested rank per automatic less than manual by participant less than
// manual by topic (DDS 1.4 section 2.2.3.11). Unresolved markers on either
// side skip the error check so the pair warns instead.
func checkLiveliness(offered, requested QoSProfile, report *CompatibilityReport) {
	if isLivelinessMarker(offered.Liveliness) || isLivelinessMarker(requested.Liveliness) {
		return
	}
	if livelinessqos4Rank(offered.Liveliness) < livelinessqos4Rank(requested.Liveliness) {
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind:   PolicyLiveliness,
			Detail: "offered " + offered.Liveliness.String() + " is weaker than requested " + requested.Liveliness.String(),
		})
	}
}

// livelinessqos4Rank orders liveliness kinds for RxO comparison.
func livelinessqos4Rank(p LivelinessPolicy) int {
	switch p {
	case LivelinessAutomatic:
		return 0
	case Livelinessqos4ManualByParticipant:
		return 1
	case LivelinessManualByTopic:
		return 2
	case LivelinessSystemDefault, LivelinessBestAvailable, LivelinessUnknown:
		return -1
	default:
		return -1
	}
}

// checkqos4Ownership records an error when offered ownership kind does not
// exactly equal requested kind per DDS 1.4 section 2.2.3.9.2. Unresolved
// markers on either side skip the error check so the pair warns instead.
// Missing kinds default to shared via the zero value for backward compat.
// Warn (not fail-closed error) is kept for markers by design: endpoint
// creation resolves markers via ResolveSystemDefaults and Validate rejects
// survivors, so matching only sees markers on legacy or unknown peers;
// existing matcher tests pin warn-only for unknown/system-default/invalid
// markers and flipping to error would break that contract.
func checkqos4Ownership(offered, requested QoSProfile, report *CompatibilityReport) {
	if isOwnershipqos4Marker(offered.Ownershipqos4) || isOwnershipqos4Marker(requested.Ownershipqos4) {
		return
	}
	if offered.Ownershipqos4 != requested.Ownershipqos4 {
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind:   Policyqos4Ownership,
			Detail: "offered " + offered.Ownershipqos4.String() + " does not match requested " + requested.Ownershipqos4.String(),
		})
	}
}

// checkPresentation records an error when the offered presentation cannot
// satisfy the request per DDS 1.4 section 2.2.3.6: offered access scope rank
// below requested rank (instance less than topic less than group), or a
// requested coherent or ordered flag without the offered flag. Invalid scopes
// on either side skip the error check so the pair warns instead, matching
// the invalid enum warn path. Fail-closed: every mismatch is an error,
// never a silent match.
func checkPresentation(offered, requested QoSProfile, report *CompatibilityReport) {
	if isPresentationMarker(offered.Presentation) || isPresentationMarker(requested.Presentation) {
		return
	}
	if presentationRank(offered.Presentation.AccessScope) < presentationRank(requested.Presentation.AccessScope) {
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind:   PolicyPresentation,
			Detail: "offered " + offered.Presentation.AccessScope.String() + " is narrower than requested " + requested.Presentation.AccessScope.String(),
		})
	}
	if requested.Presentation.CoherentAccess && !offered.Presentation.CoherentAccess {
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind:   PolicyPresentation,
			Detail: "requested coherent access needs offered coherent access",
		})
	}
	if requested.Presentation.OrderedAccess && !offered.Presentation.OrderedAccess {
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind:   PolicyPresentation,
			Detail: "requested ordered access needs offered ordered access",
		})
	}
}

// presentationRank orders access scopes for RxO comparison.
func presentationRank(s PresentationAccessScope) int {
	switch s {
	case PresentationInstance:
		return 0
	case PresentationTopic:
		return 1
	case PresentationGroup:
		return 2
	default:
		return -1
	}
}

// checkLatencyBudget records an error when the offered latency budget is
// slower than the requested budget per DDS 1.4 section 2.2.3.8: compatible
// exactly when offered duration is at most requested duration. Zero is the
// concrete DDS default with no short-circuit, infinite requested accepts any
// offer numerically, and an infinite offer only satisfies an infinite
// request. Best available sentinels on either side skip the error check so
// the pair warns instead. Malformed durations fail loudly in
// checkNegativeDurations; Validate still rejects sentinels and saturating
// values loudly. Fail-closed: a slower offer is incompatible, never a
// silent match.
func checkLatencyBudget(offered, requested QoSProfile, report *CompatibilityReport) {
	if IsBestAvailableDuration(offered.LatencyBudget.Duration) || IsBestAvailableDuration(requested.LatencyBudget.Duration) {
		return
	}
	if offered.LatencyBudget.Duration.Compare(requested.LatencyBudget.Duration) > 0 {
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind: PolicyLatencyBudget,
			Detail: "offered latency budget " + offered.LatencyBudget.Duration.String() +
				" is slower than requested " + requested.LatencyBudget.Duration.String(),
		})
	}
}

// checkLease records an error when a default lease publisher meets a non
// default request, or when the requested lease is shorter than the offered
// one. A shorter offered lease always satisfies a longer request, matching
// the deadline rule that offered must be at most requested. A requested
// unspecified or infinite means no constraint and always flows, while an
// offered unspecified or infinite is the default and cannot satisfy a finite
// request. Best available sentinels on either side skip the error check so
// the pair warns instead; the marker is checked before any String call so
// sentinel values never leak into error text.
func checkLease(offered, requested QoSProfile, report *CompatibilityReport) {
	if IsBestAvailableDuration(offered.LeaseDuration) || IsBestAvailableDuration(requested.LeaseDuration) {
		return
	}
	if requested.LeaseDuration.IsUnspecified() || requested.LeaseDuration.IsInfinite() {
		return
	}
	switch {
	case offered.LeaseDuration.IsUnspecified() || offered.LeaseDuration.IsInfinite():
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind:   PolicyLeaseDuration,
			Detail: "offered default lease cannot satisfy requested lease " + requested.LeaseDuration.String(),
		})
	case requested.LeaseDuration.Compare(offered.LeaseDuration) < 0:
		report.Errors = append(report.Errors, CompatibilityIssue{
			Kind: PolicyLeaseDuration,
			Detail: "requested lease " + requested.LeaseDuration.String() +
				" is shorter than offered lease " + offered.LeaseDuration.String(),
		})
	default:
	}
}

// warnUnresolvedMarkers records one warning per RxO policy carrying an
// unresolved marker on either side, including best available sentinel
// durations for deadline and lease. History, depth, lifespan, and the
// avoidance flag never warn: they do not affect matching. Lifespan sentinels
// stay silent here by rule and are rejected loudly by Validate instead.
// Presentation warns on invalid scopes; latency budget warns on sentinels.
// Omitted presentation (instance without flags) and zero latency budget are
// concrete DDS defaults and never warn.
func warnUnresolvedMarkers(offered, requested QoSProfile, report *CompatibilityReport) {
	warnMarker(report, PolicyReliability, offered.Reliability.String(), requested.Reliability.String(),
		isReliabilityMarker(offered.Reliability) || isReliabilityMarker(requested.Reliability))
	warnMarker(report, PolicyDurability, offered.Durability.String(), requested.Durability.String(),
		isDurabilityMarker(offered.Durability) || isDurabilityMarker(requested.Durability))
	warnMarker(report, PolicyLiveliness, offered.Liveliness.String(), requested.Liveliness.String(),
		isLivelinessMarker(offered.Liveliness) || isLivelinessMarker(requested.Liveliness))
	warnMarker(report, Policyqos4Ownership, offered.Ownershipqos4.String(), requested.Ownershipqos4.String(),
		isOwnershipqos4Marker(offered.Ownershipqos4) || isOwnershipqos4Marker(requested.Ownershipqos4))
	warnMarker(report, PolicyPresentation, offered.Presentation.String(), requested.Presentation.String(),
		isPresentationMarker(offered.Presentation) || isPresentationMarker(requested.Presentation))
	if IsBestAvailableDuration(offered.Deadline) || IsBestAvailableDuration(requested.Deadline) {
		warnMarker(report, PolicyDeadline, offered.Deadline.String(), requested.Deadline.String(), true)
	}
	if IsBestAvailableDuration(offered.LeaseDuration) || IsBestAvailableDuration(requested.LeaseDuration) {
		warnMarker(report, PolicyLeaseDuration, offered.LeaseDuration.String(), requested.LeaseDuration.String(), true)
	}
	if IsBestAvailableDuration(offered.LatencyBudget.Duration) || IsBestAvailableDuration(requested.LatencyBudget.Duration) {
		warnMarker(report, PolicyLatencyBudget, offered.LatencyBudget.Duration.String(), requested.LatencyBudget.Duration.String(), true)
	}
}

// warnMarker appends one warning when unresolved is true.
func warnMarker(report *CompatibilityReport, kind PolicyKind, offered, requested string, unresolved bool) {
	if !unresolved {
		return
	}
	report.Warnings = append(report.Warnings, CompatibilityIssue{
		Kind:   kind,
		Detail: "unresolved policy offered " + offered + " requested " + requested + "; resolve before entity creation",
	})
}

// isReliabilityMarker reports whether p still needs resolution: any non
// concrete value, including system default, unknown, best available, and
// invalid enums.
func isReliabilityMarker(p ReliabilityPolicy) bool {
	return p != ReliabilityReliable && p != ReliabilityBestEffort
}

// isDurabilityMarker reports whether p still needs resolution: any non
// concrete value, including system default, unknown, best available, and
// invalid enums.
func isDurabilityMarker(p DurabilityPolicy) bool {
	return p != DurabilityTransientLocal && p != DurabilityVolatile && p != Durabilityqos4Transient && p != Durabilityqos4Persistent
}

// isLivelinessMarker reports whether p still needs resolution: any non
// concrete value, including system default, unknown, best available, and
// invalid enums.
func isLivelinessMarker(p LivelinessPolicy) bool {
	return p != LivelinessAutomatic && p != LivelinessManualByTopic && p != Livelinessqos4ManualByParticipant
}

// isOwnershipqos4Marker reports whether p still needs resolution: any non
// concrete value, including system default, unknown, best available, and
// invalid enums. Missing zero value is shared and concrete.
func isOwnershipqos4Marker(p Ownershipqos4Policy) bool {
	return p != Ownershipqos4Shared && p != Ownershipqos4Exclusive
}

// isPresentationMarker reports whether p still needs resolution: any
// presentation with an invalid access scope, including out of range enums.
func isPresentationMarker(p PresentationQosPolicy) bool {
	return p.AccessScope != PresentationInstance && p.AccessScope != PresentationTopic && p.AccessScope != PresentationGroup
}
