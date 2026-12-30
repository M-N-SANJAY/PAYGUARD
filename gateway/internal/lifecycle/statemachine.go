package lifecycle

// Payment attempt states persisted in PostgreSQL payment_attempts.state.
const (
	AttemptReceived           = "RECEIVED"
	AttemptBlocked            = "BLOCKED"
	AttemptAskUser            = "ASK_USER"
	AttemptHeld               = "HELD"
	AttemptSent               = "SENT"
	AttemptProviderAuthorized = "PROVIDER_AUTHORIZED"
	AttemptCaptureSent        = "CAPTURE_SENT"
	AttemptSucceeded          = "SUCCEEDED"
	AttemptFailed             = "FAILED"
	AttemptUnknown            = "UNKNOWN"
	AttemptAborted            = "ABORTED"
	AttemptExpired            = "EXPIRED"
)

// Permit states persisted in PostgreSQL permits.state.
const (
	PermitIssued               = "ISSUED"
	PermitSentToProvider       = "SENT_TO_PROVIDER"
	PermitAuthorizedAtProvider = "AUTHORIZED_AT_PROVIDER"
	PermitCapturePending       = "CAPTURE_PENDING"
	PermitCaptured             = "CAPTURED"
	PermitProviderDeclined     = "PROVIDER_DECLINED"
	PermitUnknownInDoubt       = "UNKNOWN_IN_DOUBT"
	PermitAbortedOnRevocation  = "ABORTED_ON_REVOCATION"
	PermitExpired              = "EXPIRED"
)

// Mission lifecycle states persisted in PostgreSQL missions.status.
const (
	MissionDraft   = "DRAFT"
	MissionActive  = "ACTIVE"
	MissionPaused  = "PAUSED"
	MissionUsedUp  = "USED_UP"
	MissionExpired = "EXPIRED"
	MissionRevoked = "REVOKED"
)

var legalAttemptTransitions = map[string]map[string]bool{
	AttemptReceived: {
		AttemptBlocked: true,
		AttemptAskUser: true,
		AttemptHeld:    true,
	},
	AttemptAskUser: {
		AttemptHeld:    true, // single-use authenticated user approval resumption only
		AttemptAborted: true, // explicit user cancellation during step-up review
	},
	AttemptHeld: {
		AttemptSent:    true,
		AttemptAborted: true,
		AttemptExpired: true,
	},
	AttemptSent: {
		AttemptProviderAuthorized: true,
		AttemptFailed:             true,
		AttemptUnknown:            true,
		AttemptSucceeded:          true, // recovery only if provider confirms capture
	},
	AttemptProviderAuthorized: {
		AttemptCaptureSent: true,
		AttemptFailed:      true,
		AttemptExpired:     true,
		AttemptSucceeded:   true, // recovery only if provider confirms capture
	},
	AttemptCaptureSent: {
		AttemptSucceeded: true,
		AttemptFailed:    true,
		AttemptUnknown:   true,
	},
	AttemptUnknown: {
		AttemptProviderAuthorized: true, // authoritative provider evidence only
		AttemptSucceeded:          true, // authoritative provider evidence only
		AttemptFailed:             true, // authoritative provider evidence only
		AttemptUnknown:            true, // remains UNKNOWN if provider still inconclusive
	},
}

var legalPermitTransitions = map[string]map[string]bool{
	PermitIssued: {
		PermitSentToProvider:      true,
		PermitAbortedOnRevocation: true,
		PermitExpired:             true,
	},
	PermitSentToProvider: {
		PermitAuthorizedAtProvider: true,
		PermitProviderDeclined:     true,
		PermitUnknownInDoubt:       true,
		PermitCaptured:             true, // recovery only if provider confirms capture
	},
	PermitAuthorizedAtProvider: {
		PermitCapturePending:   true,
		PermitProviderDeclined: true,
		PermitExpired:          true,
		PermitCaptured:         true, // recovery only if provider confirms capture
	},
	PermitCapturePending: {
		PermitCaptured:         true,
		PermitProviderDeclined: true,
		PermitUnknownInDoubt:   true,
	},
	PermitUnknownInDoubt: {
		PermitAuthorizedAtProvider: true, // authoritative provider evidence only
		PermitCaptured:             true, // authoritative provider evidence only
		PermitProviderDeclined:     true, // authoritative provider evidence only
		PermitUnknownInDoubt:       true,
	},
}

var legalMissionTransitions = map[string]map[string]bool{
	MissionDraft: {
		MissionActive:  true,
		MissionRevoked: true,
		MissionExpired: true,
	},
	MissionActive: {
		MissionDraft:   true, // modification creates new unapproved version
		MissionPaused:  true,
		MissionUsedUp:  true,
		MissionExpired: true,
		MissionRevoked: true,
	},
	MissionPaused: {
		MissionDraft:   true, // modification creates new unapproved version
		MissionActive:  true,
		MissionExpired: true,
		MissionRevoked: true,
	},
}

// CanTransitionAttempt returns true only for explicitly permitted payment attempt transitions.
func CanTransitionAttempt(from, to string) bool {
	next, ok := legalAttemptTransitions[from]
	if !ok {
		return false
	}
	return next[to]
}

// CanTransitionPermit returns true only for explicitly permitted permit transitions.
func CanTransitionPermit(from, to string) bool {
	next, ok := legalPermitTransitions[from]
	if !ok {
		return false
	}
	return next[to]
}

// CanTransitionMission returns true only for explicitly permitted Mission status transitions.
func CanTransitionMission(from, to string) bool {
	next, ok := legalMissionTransitions[from]
	if !ok {
		return false
	}
	return next[to]
}

// IsTerminalAttempt returns true for states from which no further transitions are allowed.
func IsTerminalAttempt(state string) bool {
	switch state {
	case AttemptBlocked, AttemptSucceeded, AttemptFailed, AttemptAborted, AttemptExpired:
		return true
	default:
		return false
	}
}
