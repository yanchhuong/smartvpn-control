package cloud

import (
	"errors"
	"fmt"
	"math"
	"time"
)

// State is how this device stands with Smart Axus Cloud, in words a person
// can act on (acceptance criterion S4-05).
type State string

const (
	StateApproved         State = "approved"
	StateWaiting          State = "waiting-for-approval"
	StateRejected         State = "rejected"
	StateRevoked          State = "revoked"
	StateTenantSuspended  State = "tenant-suspended"
	StateNotRecognized    State = "not-recognized"
	StateCodeRefused      State = "code-refused"
	StateAlreadyEnrolled  State = "already-enrolled"
	StateClockWrong       State = "clock-wrong"
	StateCloudUnreachable State = "cloud-unreachable"
	StateCloudBusy        State = "cloud-busy"
	StateUnexpected       State = "unexpected-answer"
)

// Final reports whether waiting longer cannot change the state by itself:
// someone has to act (an administrator, or the person at this device).
func (s State) Final() bool {
	switch s {
	case StateWaiting, StateCloudUnreachable, StateCloudBusy:
		return false
	}
	return true
}

// Classify turns the result of a status, configuration or enrollment request
// into a State and an explanation.
func Classify(st DeviceStatus, err error) (State, string) {
	if err == nil {
		switch st.Status {
		case StatusApproved:
			return StateApproved, "An administrator approved this device."
		case StatusPending:
			return StateWaiting, "Waiting for an administrator to approve this device in Smart Axus Cloud."
		}
		return StateUnexpected, "Smart Axus Cloud reported an unknown status."
	}
	var ae *APIError
	var ue *UnreachableError
	var pe *ProtocolError
	switch {
	case errors.Is(err, ErrCodeFormat):
		return StateCodeRefused, err.Error()
	case errors.As(err, &ue):
		return StateCloudUnreachable, "Can't reach Smart Axus Cloud (" + clean(ue.Err.Error()) + "). Check the network connection and the Cloud address, then try again."
	case errors.As(err, &pe):
		return StateUnexpected, pe.Error()
	case !errors.As(err, &ae):
		return StateUnexpected, err.Error()
	}
	switch ae.Code {
	case "device_revoked":
		return StateRevoked, "An administrator revoked this device. Smart Axus Cloud gives it no configuration, and other devices no longer list it as a peer."
	case "device_rejected":
		return StateRejected, "An administrator rejected this device's enrollment. To try again, ask your administrator; enrolling again needs a new device identity."
	case "tenant_suspended":
		return StateTenantSuspended, "Your organization's Smart VPN account is suspended. Contact your administrator."
	case "invalid_token":
		return StateNotRecognized, "Smart Axus Cloud does not recognize this device's identity key. The device may have been removed, or its keys replaced; it needs to enroll again."
	case "token_expired", "timestamp_out_of_range":
		return StateClockWrong, "This device's clock is too far from Smart Axus Cloud's. Correct the date and time, then try again."
	case "device_not_approved":
		return StateWaiting, "Waiting for an administrator to approve this device in Smart Axus Cloud."
	case "invalid_enrollment_code":
		return StateCodeRefused, "Smart Axus Cloud did not accept the enrollment code. It may be mistyped, already used, expired or revoked; ask your administrator for a new one."
	case "device_already_enrolled":
		return StateAlreadyEnrolled, "This device identity is already registered with Smart Axus Cloud."
	case "token_replayed":
		return StateCloudBusy, "Smart Axus Cloud saw this request's ID before; the engine will send a new request."
	case "config_signing_unavailable":
		return StateCloudBusy, "Smart Axus Cloud cannot sign configurations right now (it has no valid signing key). Try again later; Smart Axus operators have to fix this."
	}
	switch {
	case ae.HTTPStatus == 429:
		return StateCloudBusy, "Too many attempts. Try again in " + waitText(ae.RetryAfter) + "."
	case ae.HTTPStatus >= 500:
		return StateCloudBusy, fmt.Sprintf("Smart Axus Cloud had a problem (%d). Try again later.", ae.HTTPStatus)
	}
	return StateUnexpected, ae.Error()
}

func waitText(d time.Duration) string {
	if d <= 0 {
		return "a few minutes"
	}
	if d < 90*time.Second {
		return fmt.Sprintf("%d seconds", int(math.Ceil(d.Seconds())))
	}
	return fmt.Sprintf("%d minutes", int(math.Ceil(d.Minutes())))
}
