package cloud

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Enrollment is what this machine remembers about its enrollment. It holds no
// secret: the Cloud address, IDs and the identity key's ID. It is kept with
// the keys, where only the engine can change it, because a changed Cloud
// address would send the device's requests elsewhere.
type Enrollment struct {
	CloudURL      string    `json:"cloudUrl"`
	DeviceID      string    `json:"deviceId"`
	TenantID      string    `json:"tenantId"`
	DeviceName    string    `json:"deviceName"`
	IdentityKeyID string    `json:"identityKeyId"`
	EnrolledAt    time.Time `json:"enrolledAt"`
}

// EnrollmentFile is the name of the enrollment record in the key folder.
const EnrollmentFile = "enrollment.json"

// Files stores the enrollment record. secret.FileStore implements it.
type Files interface {
	ReadFile(name string) ([]byte, error)
	WriteFile(name string, data []byte) error
}

// ErrNotEnrolled is returned by LoadEnrollment when there is no record.
var ErrNotEnrolled = errors.New("this machine is not enrolled with Smart Axus Cloud; run enroll first")

// LoadEnrollment reads the record and checks it belongs to identity. notFound
// is the store's "no such file" error.
func LoadEnrollment(files Files, notFound error, identity ed25519.PublicKey) (Enrollment, error) {
	data, err := files.ReadFile(EnrollmentFile)
	if errors.Is(err, notFound) {
		return Enrollment{}, ErrNotEnrolled
	}
	if err != nil {
		return Enrollment{}, err
	}
	var e Enrollment
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return Enrollment{}, fmt.Errorf("the enrollment record %s cannot be read: %w", EnrollmentFile, err)
	}
	if _, _, err := ParseBaseURL(e.CloudURL); err != nil {
		return Enrollment{}, fmt.Errorf("the enrollment record %s: %w", EnrollmentFile, err)
	}
	if !validUUID(e.DeviceID) || !validUUID(e.TenantID) {
		return Enrollment{}, fmt.Errorf("the enrollment record %s has no valid device or tenant ID", EnrollmentFile)
	}
	if identity != nil && e.IdentityKeyID != KeyID(identity) {
		return Enrollment{}, fmt.Errorf("the enrollment record %s was made for another identity key; this machine's identity key has changed", EnrollmentFile)
	}
	return e, nil
}

// SaveEnrollment writes the record, replacing an earlier one.
func SaveEnrollment(files Files, e Enrollment) error {
	data, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return err
	}
	return files.WriteFile(EnrollmentFile, append(data, '\n'))
}

// CheckSameDevice refuses a status answer about another device or tenant.
func CheckSameDevice(st DeviceStatus, e Enrollment) error {
	if st.DeviceID != e.DeviceID || st.TenantID != e.TenantID {
		return &ProtocolError{Problem: fmt.Sprintf("Cloud answered for device %s in tenant %s, but this machine is device %s in tenant %s", st.DeviceID, st.TenantID, e.DeviceID, e.TenantID)}
	}
	return nil
}

// Resume returns a client for the Cloud this machine enrolled with.
func Resume(e Enrollment, signer Signer) (*Client, error) {
	u, _, err := ParseBaseURL(e.CloudURL)
	if err != nil {
		return nil, err
	}
	return &Client{BaseURL: u, Signer: signer}, nil
}

// WaitOptions controls WaitForDecision.
type WaitOptions struct {
	Interval time.Duration                  // time between questions; at least 1 s
	OnChange func(State, string, time.Time) // called when the state changes
}

// WaitForDecision asks Cloud for the device's status until an administrator
// has decided (approved, rejected or revoked), the tenant is found suspended,
// or ctx ends. While Cloud cannot be reached it keeps asking. It returns the
// last state seen and its explanation.
func (c *Client) WaitForDecision(ctx context.Context, e Enrollment, opt WaitOptions) (State, string) {
	interval := max(opt.Interval, time.Second)
	last := State("")
	var lastWhy string
	for {
		st, err := c.Status(ctx)
		if err == nil {
			err = CheckSameDevice(st, e)
		}
		if ctx.Err() != nil && last != "" {
			return last, lastWhy
		}
		state, why := Classify(st, err)
		if state != last && opt.OnChange != nil {
			opt.OnChange(state, why, c.now())
		}
		last, lastWhy = state, why
		if state.Final() {
			return state, why
		}
		wait := interval
		var ae *APIError
		if errors.As(err, &ae) && ae.RetryAfter > wait {
			wait = ae.RetryAfter
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return last, lastWhy
		case <-t.C:
		}
	}
}
