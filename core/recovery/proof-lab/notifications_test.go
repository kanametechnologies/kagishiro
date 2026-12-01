package prooflab

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"reflect"
	"runtime"
	"testing"
	"time"
)

var noticeOutput = flag.String("notice-evidence", "", "write a new redacted SP02-04 report")

const contactFixture = "../../../test-fixtures/vault-history/snapshots/contact-authority.json"
const vaultFixture = "../../../test-fixtures/vault-history/snapshots/L/vault.json"

func jsonFixture(path string, value any) string {
	raw := must(os.ReadFile(path))
	if err := json.Unmarshal(raw, value); err != nil {
		panic(err)
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

type noticeState struct {
	SMS           int `json:"smsSent"`
	Email         int `json:"emailSent"`
	Ready         int `json:"eligibleRequests"`
	Continued     int `json:"continuations"`
	OldRecipients int `json:"obsoleteRecipientDeliveries"`
}

type noticeStep struct {
	Operation string      `json:"operation"`
	Expected  string      `json:"expectedDecision"`
	Observed  string      `json:"observedDecision"`
	State     noticeState `json:"after"`
}

type noticeReceipt struct {
	Request    string `json:"requestAlias"`
	Channel    string `json:"channel"`
	Recipient  string `json:"recipientAlias"`
	Generation int    `json:"contactGeneration"`
	Purpose    string `json:"purpose"`
	Device     string `json:"deviceAlias"`
}

type noticeTrial struct {
	Case             string            `json:"case"`
	Before           noticeState       `json:"before"`
	Steps            []noticeStep      `json:"steps"`
	After            noticeState       `json:"after"`
	Receipts         []noticeReceipt   `json:"receipts"`
	RegisteredBefore map[string]string `json:"fixtureDevicesBefore"`
	RegisteredAfter  map[string]string `json:"fixtureDevicesAfter"`
}

type noticeTest struct {
	t      *testing.T
	f      *noticeFlow
	tick   time.Time
	oldSMS string
	record noticeTrial
}

func (r *noticeTest) permit(request string) (transaction, string) {
	v := r.f.v
	tx := transaction{scope: v.policy, Request: request, Device: "new-device-fixture", Verifier: fingerprint(v.public),
		Issued: r.tick.Unix(), Expires: r.tick.Add(proofTTL).Unix()}
	handle := rand.Text()
	// Story 04 accepts an isolated, already-issued permit at its input boundary.
	v.permits[handle] = tx
	return tx, handle
}

func (r *noticeTest) state() noticeState {
	f := r.f
	f.v.mu.Lock()
	defer f.v.mu.Unlock()
	s := noticeState{SMS: len(f.sms.deliveries), Email: len(f.email.deliveries)}
	for _, msg := range f.sms.deliveries {
		if msg.recipient == r.oldSMS {
			s.OldRecipients++
		}
	}
	for _, req := range f.requests {
		if req.continued {
			s.Continued++
		} else if _, err := f.request(req.tx); err == nil && req.challenges["sms"].verified && req.challenges["email"].verified {
			s.Ready++
		}
	}
	return s
}

func (r *noticeTest) step(operation, expected string, action func() error) {
	r.t.Helper()
	got := "accepted"
	if err := action(); err != nil {
		got = err.Error()
	}
	if got != expected {
		r.t.Fatalf("%s: expected %s, observed %s", operation, expected, got)
	}
	r.record.Steps = append(r.record.Steps, noticeStep{operation, expected, got, r.state()})
}

func (r *noticeTest) send(id string) (transaction, string) {
	tx, handle := r.permit(id)
	r.step("dispatch-"+id, "accepted", func() error { return r.f.dispatch(handle, tx) })
	if _, present := r.f.v.permits[handle]; present {
		r.t.Fatal("used permit retained at verifier")
	}
	return tx, handle
}

func (r *noticeTest) respond(tx transaction, channel, expected string) {
	in := &r.f.sms
	if channel == "email" {
		in = &r.f.email
	}
	msg, exists := in.messages[tx.Request]
	if !exists {
		r.t.Fatalf("%s: missing test-recipient message", channel)
	}
	r.step("confirm-"+channel+"-"+tx.Request, expected, func() error { return r.f.confirm(tx, channel, msg.code) })
}

func (r *noticeTest) next(tx transaction, expected string) {
	r.step("continue-"+tx.Request, expected, func() error { return r.f.continueOnce(tx) })
}

func TestNoticeFlow(t *testing.T) {
	start := time.Now().UTC()
	var contacts struct {
		Owner    string `json:"ownerId"`
		Vault    string `json:"vaultId"`
		Current  int    `json:"currentVersion"`
		Bindings []struct {
			Version    int
			SMS, Email string
		}
	}
	contactSHA := jsonFixture(contactFixture, &contacts)
	if len(contacts.Bindings) != 2 || contacts.Current != 2 || contacts.Bindings[1].Version != contacts.Current {
		t.Fatal("unrecognized synthetic contact fixture")
	}
	old, current := contacts.Bindings[0], contacts.Bindings[1]
	if old.SMS == current.SMS || old.Email != current.Email {
		t.Fatal("expected SMS rotation with stable email")
	}
	origin := scope{Owner: contacts.Owner, Deployment: "origin-fixture", Vault: contacts.Vault, Purpose: "recover-lost-devices", Generation: current.Version}
	binding := noticeBinding{contacts.Owner, contacts.Vault, current.Version, current.SMS, current.Email}
	readDevices := func() map[string]string {
		var vault struct{ Devices map[string]string }
		jsonFixture(vaultFixture, &vault)
		return vault.Devices
	}
	report := struct {
		Story      string        `json:"story"`
		Started    time.Time     `json:"startedUTC"`
		Toolchain  string        `json:"goVersion"`
		Platform   string        `json:"platform"`
		ContactSHA string        `json:"contactFixtureSHA256"`
		Trials     []noticeTrial `json:"trials"`
	}{"SP02-04", start, runtime.Version(), runtime.GOOS + "/" + runtime.GOARCH, contactSHA, nil}
	run := func(name string, want noticeState, work func(*noticeTest)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			r := &noticeTest{t: t, tick: start.Truncate(time.Second), oldSMS: old.SMS, record: noticeTrial{Case: name, Receipts: []noticeReceipt{}}}
			v := must(newVerifier(origin, func() time.Time { return r.tick }))
			r.f = newNoticeFlow(v, binding)
			r.record.Before = r.state()
			r.record.RegisteredBefore = readDevices()
			if r.record.Before != (noticeState{}) {
				t.Fatal("collector starts nonempty")
			}
			work(r)
			r.record.After = r.state()
			if r.record.After != want {
				t.Fatalf("expected %+v, observed %+v", want, r.record.After)
			}
			for _, side := range []struct {
				channel, recipient string
				inbox              localInbox
			}{
				{"sms", current.SMS, r.f.sms}, {"email", current.Email, r.f.email},
			} {
				for _, msg := range side.inbox.deliveries {
					if msg.recipient != side.recipient || msg.tx.Generation != current.Version {
						t.Fatal("delivery did not use current binding")
					}
					r.record.Receipts = append(r.record.Receipts, noticeReceipt{msg.tx.Request, side.channel, msg.recipient, msg.tx.Generation, msg.tx.Purpose, msg.tx.Device})
				}
			}
			r.record.RegisteredAfter = readDevices()
			if r.record.RegisteredBefore["device-A"] != "authorized" || len(r.record.RegisteredBefore) != 2 ||
				!reflect.DeepEqual(r.record.RegisteredBefore, r.record.RegisteredAfter) {
				t.Fatal("device registry differs")
			}
			report.Trials = append(report.Trials, r.record)
		})
	}
	sent := noticeState{SMS: 1, Email: 1}
	run("AC01-valid-concurrent-retries", noticeState{SMS: 1, Email: 1, Continued: 1}, func(r *noticeTest) {
		tx, handle := r.permit("r1")
		parallel := func(operation string, action func() error, want []string) {
			gate := make(chan struct{})
			out := make(chan error, len(want))
			for range want {
				go func() { <-gate; out <- action() }()
			}
			close(gate)
			matches := map[string]int{}
			for _, x := range want {
				matches[x]++
			}
			for range want {
				err := <-out
				got := "accepted"
				if err != nil {
					got = err.Error()
				}
				if matches[got] == 0 {
					r.t.Fatalf("%s: unexpected result %s", operation, got)
				}
				matches[got]--
				r.record.Steps = append(r.record.Steps, noticeStep{operation, got, got, r.state()})
			}
		}
		parallel("repeat-dispatch", func() error { return r.f.dispatch(handle, tx) }, []string{"accepted", "accepted"})
		if _, remains := r.f.v.permits[handle]; remains {
			r.t.Fatal("permit not consumed")
		}
		r.step("dispatch-without-original-handle", "permit-context-mismatch", func() error { return r.f.dispatch("", tx) })
		r.next(tx, "both-channels-required")
		r.respond(tx, "sms", "accepted")
		r.respond(tx, "sms", "channel-already-verified")
		r.next(tx, "both-channels-required")
		r.respond(tx, "email", "accepted")
		if r.state().Ready != 1 {
			r.t.Fatal("both channels did not enable exactly one request")
		}
		parallel("repeat-continuation", func() error { return r.f.continueOnce(tx) }, []string{"accepted", "already-continued"})
	})
	run("AC02-no-permit", noticeState{}, func(r *noticeTest) {
		tx, h := r.permit("absent")
		delete(r.f.v.permits, h)
		r.step("dispatch-no-permit", "no-live-permit", func() error { return r.f.dispatch(h, tx) })
		r.next(tx, "unknown-request")
	})
	for _, channel := range []string{"sms", "email"} {
		run("AC02-only-"+channel, sent, func(r *noticeTest) {
			tx, _ := r.send("single")
			r.respond(tx, channel, "accepted")
			r.next(tx, "both-channels-required")
		})
	}
	run("AC02-expired-permit", noticeState{}, func(r *noticeTest) {
		tx, h := r.permit("expired-permit")
		r.tick = r.tick.Add(proofTTL)
		r.step("dispatch-at-expiry", "expired", func() error { return r.f.dispatch(h, tx) })
		r.next(tx, "unknown-request")
	})
	run("AC02-expired-second-response", sent, func(r *noticeTest) {
		tx, _ := r.send("expired-response")
		r.respond(tx, "sms", "accepted")
		r.tick = r.tick.Add(proofTTL)
		r.respond(tx, "email", "expired")
		r.next(tx, "expired")
	})
	run("AC02-cross-request-pair", noticeState{SMS: 2, Email: 2}, func(r *noticeTest) {
		a, _ := r.send("pair-a")
		b, _ := r.send("pair-b")
		r.respond(a, "sms", "accepted")
		r.respond(b, "email", "accepted")
		r.step("confirm-a-with-b-email", "invalid-channel-response", func() error { return r.f.confirm(a, "email", r.f.email.messages[b.Request].code) })
		r.next(a, "both-channels-required")
		r.next(b, "both-channels-required")
	})
	for _, field := range []string{"purpose", "device"} {
		run("AC02-mismatched-"+field, sent, func(r *noticeTest) {
			tx, _ := r.send("bound")
			r.respond(tx, "sms", "accepted")
			changed := tx
			if field == "purpose" {
				changed.Purpose = "migrate-deployment"
			} else {
				changed.Device = "other-device"
			}
			r.step("confirm-with-changed-"+field, "transaction-mismatch", func() error { return r.f.confirm(changed, "email", r.f.email.messages[tx.Request].code) })
			r.next(tx, "both-channels-required")
		})
	}
	run("AC02-binding-rotated-after-send", sent, func(r *noticeTest) {
		tx, _ := r.send("rotation")
		r.respond(tx, "sms", "accepted")
		r.f.v.policy.Generation++
		r.respond(tx, "email", "stale-contact-generation")
		r.next(tx, "stale-contact-generation")
	})
	run("AC02-old-binding-before-send", noticeState{}, func(r *noticeTest) {
		tx, h := r.permit("wrong-binding")
		r.f.binding = noticeBinding{contacts.Owner, contacts.Vault, old.Version, old.SMS, old.Email}
		r.step("dispatch-old-binding", "invalid-contact-binding", func() error { return r.f.dispatch(h, tx) })
		r.next(tx, "unknown-request")
	})
	run("AC02-channel-swap", sent, func(r *noticeTest) {
		tx, _ := r.send("mixed-channels")
		r.respond(tx, "sms", "accepted")
		r.step("confirm-email-with-sms-response", "invalid-channel-response", func() error { return r.f.confirm(tx, "email", r.f.sms.messages[tx.Request].code) })
		r.next(tx, "both-channels-required")
	})
	run("AC02-expired-after-both-responses", sent, func(r *noticeTest) {
		tx, _ := r.send("stale-handoff")
		r.respond(tx, "email", "accepted")
		r.respond(tx, "sms", "accepted")
		if r.state().Ready != 1 {
			r.t.Fatal("positive eligibility control failed")
		}
		r.tick = r.tick.Add(proofTTL)
		r.next(tx, "expired")
	})
	if t.Failed() {
		return
	}
	t.Logf("%d trials; each fixture registry and both channel delivery counts checked", len(report.Trials))
	if *noticeOutput != "" {
		f := must(os.OpenFile(*noticeOutput, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600))
		enc := json.NewEncoder(f)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
