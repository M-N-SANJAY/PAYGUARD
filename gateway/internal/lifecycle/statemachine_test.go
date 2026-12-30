package lifecycle

import (
	"math/rand"
	"testing"
)

func TestRandomizedStateTransitionsFailClosed(t *testing.T) {
	attemptStates := []string{
		AttemptReceived, AttemptBlocked, AttemptAskUser, AttemptHeld, AttemptSent,
		AttemptProviderAuthorized, AttemptCaptureSent, AttemptSucceeded,
		AttemptFailed, AttemptUnknown, AttemptAborted, AttemptExpired,
	}
	permitStates := []string{
		PermitIssued, PermitSentToProvider, PermitAuthorizedAtProvider,
		PermitCapturePending, PermitCaptured, PermitProviderDeclined,
		PermitUnknownInDoubt, PermitAbortedOnRevocation, PermitExpired,
	}

	// Terminal states must never transition anywhere.
	for _, from := range []string{AttemptBlocked, AttemptSucceeded, AttemptFailed, AttemptAborted, AttemptExpired} {
		for _, to := range attemptStates {
			if CanTransitionAttempt(from, to) {
				t.Fatalf("illegal transition from terminal attempt state %s -> %s", from, to)
			}
		}
	}
	// ASK_USER may transition only to HELD (via authenticated approval resumption) or ABORTED (explicit user cancel).
	if !CanTransitionAttempt(AttemptAskUser, AttemptAborted) {
		t.Fatalf("expected ASK_USER -> ABORTED to be legal for user cancellation")
	}
	if !CanTransitionAttempt(AttemptAskUser, AttemptHeld) {
		t.Fatalf("expected ASK_USER -> HELD to be legal for authenticated approval resumption")
	}
	for _, forbidden := range []string{AttemptSent, AttemptProviderAuthorized, AttemptCaptureSent, AttemptSucceeded} {
		if CanTransitionAttempt(AttemptAskUser, forbidden) {
			t.Fatalf("illegal transition from ASK_USER -> %s", forbidden)
		}
	}
	for _, from := range []string{PermitCaptured, PermitProviderDeclined, PermitAbortedOnRevocation, PermitExpired} {
		for _, to := range permitStates {
			if CanTransitionPermit(from, to) {
				t.Fatalf("illegal transition from terminal permit state %s -> %s", from, to)
			}
		}
	}

	// UNKNOWN must never transition back to HELD/SENT/ISSUED (no blind retry).
	for _, forbidden := range []string{AttemptReceived, AttemptHeld, AttemptSent, AttemptCaptureSent, AttemptAborted, AttemptExpired} {
		if CanTransitionAttempt(AttemptUnknown, forbidden) {
			t.Fatalf("illegal UNKNOWN transition -> %s", forbidden)
		}
	}
	if CanTransitionPermit(PermitUnknownInDoubt, PermitIssued) || CanTransitionPermit(PermitUnknownInDoubt, PermitSentToProvider) {
		t.Fatalf("illegal UNKNOWN_IN_DOUBT permit transition permitting retry")
	}

	// Randomized walk checking legal invariants across 5,000 steps.
	rng := rand.New(rand.NewSource(42))
	cur := AttemptReceived
	for i := 0; i < 5000; i++ {
		if IsTerminalAttempt(cur) {
			cur = AttemptReceived
			continue
		}
		candidate := attemptStates[rng.Intn(len(attemptStates))]
		if CanTransitionAttempt(cur, candidate) {
			if cur == AttemptSent && candidate == AttemptHeld {
				t.Fatalf("SENT must never revert to HELD")
			}
			cur = candidate
		}
	}

	// Legal full happy path: HELD -> SENT -> PROVIDER_AUTHORIZED -> CAPTURE_SENT -> SUCCEEDED
	happy := []string{AttemptHeld, AttemptSent, AttemptProviderAuthorized, AttemptCaptureSent, AttemptSucceeded}
	for i := 0; i < len(happy)-1; i++ {
		if !CanTransitionAttempt(happy[i], happy[i+1]) {
			t.Fatalf("expected legal transition %s -> %s", happy[i], happy[i+1])
		}
	}
	// Legal mission cycle: DRAFT -> ACTIVE <-> PAUSED -> REVOKED
	for _, pair := range [][2]string{
		{MissionDraft, MissionActive},
		{MissionActive, MissionPaused},
		{MissionPaused, MissionActive},
		{MissionActive, MissionRevoked},
	} {
		if !CanTransitionMission(pair[0], pair[1]) {
			t.Fatalf("expected legal mission transition %s -> %s", pair[0], pair[1])
		}
	}
	if CanTransitionMission(MissionRevoked, MissionActive) || CanTransitionMission(MissionUsedUp, MissionActive) {
		t.Fatalf("terminal mission state must never reactivate")
	}
}
