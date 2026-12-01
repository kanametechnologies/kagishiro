package prooflab

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
)

// Loaded from the independent contact authority. A request cannot supply its recipient.
type noticeBinding struct {
	Owner, Vault string
	Generation   int
	SMS, Email   string
}

type localNotice struct {
	tx        transaction
	recipient string
	code      string
}

// Each synthetic channel owns its own inbox. deliveries counts actual sends,
// including duplicates, while messages supports retrieval by the test recipient.
type localInbox struct {
	messages   map[string]localNotice
	deliveries []localNotice
}

func (in *localInbox) send(tx transaction, recipient string) [32]byte {
	msg := localNotice{tx, recipient, rand.Text()}
	in.deliveries = append(in.deliveries, msg)
	in.messages[tx.Request] = msg
	return sha256.Sum256([]byte(msg.code))
}

type channelChallenge struct {
	digest   [32]byte
	verified bool
}

type noticeRequest struct {
	tx           transaction
	binding      noticeBinding
	permitDigest [32]byte
	challenges   map[string]*channelChallenge
	continued    bool
}

type noticeFlow struct {
	v          *verifier
	binding    noticeBinding
	requests   map[string]*noticeRequest
	sms, email localInbox
}

func newNoticeFlow(v *verifier, binding noticeBinding) *noticeFlow {
	return &noticeFlow{
		v: v, binding: binding, requests: make(map[string]*noticeRequest),
		sms:   localInbox{messages: make(map[string]localNotice)},
		email: localInbox{messages: make(map[string]localNotice)},
	}
}

func (f *noticeFlow) current(tx transaction) error {
	if err := f.v.current(tx); err != nil {
		return err
	}
	b := f.binding
	if b.Owner != tx.Owner || b.Vault != tx.Vault || b.Generation != tx.Generation ||
		b.SMS == "" || b.Email == "" {
		return errors.New("invalid-contact-binding")
	}
	return nil
}

// The verifier and the two in-memory deliveries share one lock/commit boundary.
// Only the trusted caller of verifier.finish receives the internal permit handle.
func (f *noticeFlow) dispatch(handle string, tx transaction) error {
	f.v.mu.Lock()
	defer f.v.mu.Unlock()
	if err := f.current(tx); err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(handle))
	if prior := f.requests[tx.Request]; prior != nil {
		if prior.tx != tx || prior.binding != f.binding ||
			subtle.ConstantTimeCompare(prior.permitDigest[:], digest[:]) != 1 {
			return errors.New("permit-context-mismatch")
		}
		return nil
	}
	permitted, ok := f.v.permits[handle]
	if !ok || handle == "" {
		return errors.New("no-live-permit")
	}
	if permitted != tx {
		return errors.New("permit-context-mismatch")
	}
	f.requests[tx.Request] = &noticeRequest{
		tx: tx, binding: f.binding, permitDigest: digest,
		challenges: map[string]*channelChallenge{
			"sms":   {digest: f.sms.send(tx, f.binding.SMS)},
			"email": {digest: f.email.send(tx, f.binding.Email)},
		},
	}
	delete(f.v.permits, handle)
	return nil
}

// Caller already holds the verifier's lock. Every transition checks the current
// authority and the complete transaction, even after both channels have responded.
func (f *noticeFlow) request(tx transaction) (*noticeRequest, error) {
	req := f.requests[tx.Request]
	if req == nil {
		return nil, errors.New("unknown-request")
	}
	if req.tx != tx {
		return nil, errors.New("transaction-mismatch")
	}
	if err := f.current(tx); err != nil {
		return nil, err
	}
	if req.binding != f.binding {
		return nil, errors.New("contact-binding-changed")
	}
	if req.continued {
		return nil, errors.New("already-continued")
	}
	return req, nil
}

func (f *noticeFlow) confirm(tx transaction, channel, response string) error {
	f.v.mu.Lock()
	defer f.v.mu.Unlock()
	req, err := f.request(tx)
	if err != nil {
		return err
	}
	challenge := req.challenges[channel]
	if challenge == nil {
		return errors.New("unknown-channel")
	}
	digest := sha256.Sum256([]byte(response))
	if subtle.ConstantTimeCompare(digest[:], challenge.digest[:]) != 1 {
		return errors.New("invalid-channel-response")
	}
	if challenge.verified {
		return errors.New("channel-already-verified")
	}
	challenge.verified = true
	return nil
}

// A successful return signals a single handoff. This package has no device
// registration or Vault authorization API.
func (f *noticeFlow) continueOnce(tx transaction) error {
	f.v.mu.Lock()
	defer f.v.mu.Unlock()
	req, err := f.request(tx)
	if err != nil {
		return err
	}
	if !req.challenges["sms"].verified || !req.challenges["email"].verified {
		return errors.New("both-channels-required")
	}
	req.continued = true
	return nil
}
