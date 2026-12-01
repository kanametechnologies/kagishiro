package prooflab

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"reflect"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/bytemare/opaque"
)

var evidencePath = flag.String("evidence", "", "write redacted observations to a new JSON file")

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func requireError(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || err.Error() != want {
		t.Fatalf("decision = %v, want %s", err, want)
	}
}

func TestReferenceFinish(t *testing.T) {
	// RFC 9807 Appendix C.1.1.4, KE3. Only public vector data enters this test.
	expected := must(hex.DecodeString("4455df4f810ac31a6748835888564b536e6da5d9944dfea9e34defb9575fe5e2661ef61d2ae3929bcf57e53d464113d364365eb7d1a57b629707ca48da18e442"))
	s := must(configuration().Server())
	for _, valid := range []bool{true, false} {
		wire := bytes.Clone(expected)
		if !valid {
			wire[0] ^= 1
		}
		msg := must(s.Deserialize.KE3(wire))
		if (s.LoginFinish(msg, expected) == nil) != valid {
			t.Fatalf("KE3 accepted != %v", valid)
		}
	}
}

// The old client exists only in this setup function. The authority receives the serialized
// registration record and its own secrets, never the password. Only the public pin leaves setup.
func enrollBeforeLoss(v *verifier, password []byte) string {
	c := must(configuration().Client())
	defer c.ClearState()
	pin := fingerprint(v.public)
	credential := []byte(rand.Text())
	request := must(c.RegistrationInit(password)).Serialize()
	reply := must(v.pake.RegistrationResponse(must(v.pake.Deserialize.RegistrationRequest(request)), credential, nil)).Serialize()
	r := must(c.Deserialize.RegistrationResponse(reply))
	if fingerprint(r.ServerPublicKey) != pin {
		panic("enrollment pin mismatch")
	}
	record, export, err := c.RegistrationFinalize(r, []byte(v.policy.Owner), []byte(pin))
	if err != nil {
		panic(err)
	}
	clear(export)
	v.record = &opaque.ClientRecord{RegistrationRecord: must(v.pake.Deserialize.RegistrationRecord(record.Serialize())), CredentialIdentifier: credential, ClientIdentity: []byte(v.policy.Owner)}
	return pin
}

type observation struct {
	Case            string   `json:"case"`
	Decision        string   `json:"firstDecision"`
	Delta           counters `json:"delta"`
	BeforeVaultRead bool     `json:"beforeVaultRead"`
	AfterVaultRead  bool     `json:"afterVaultRead"`
}

func fields(data any) []string {
	var parsed map[string]json.RawMessage
	err := json.Unmarshal(must(json.Marshal(data)), &parsed)
	if err != nil {
		panic(err)
	}
	keys := make([]string, 0, len(parsed))
	for key := range parsed {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func TestRecovery(t *testing.T) {
	fixture := must(os.ReadFile("../../../test-fixtures/vault-history/snapshots/contact-authority.json"))
	var binding struct {
		Owner      string `json:"ownerId"`
		Vault      string `json:"vaultId"`
		Generation int    `json:"currentVersion"`
	}
	if err := json.Unmarshal(fixture, &binding); err != nil || binding.Generation != 2 {
		t.Fatal("invalid contact authority")
	}
	origin := scope{binding.Owner, "origin-fixture", binding.Vault, "recover-lost-devices", binding.Generation, "", ""}
	master := []byte(rand.Text())
	defer clear(master)
	tick := time.Now().UTC().Truncate(time.Second)
	runStarted := tick
	v := must(newVerifier(origin, func() time.Time { return tick }))
	pin := enrollBeforeLoss(v, master)
	started := func(d *device, input []byte) challenge {
		return must(v.begin(must(d.start(v.public, input))))
	}
	complete := func() (*device, response) {
		d := must(freshDevice(v.policy, pin))
		return d, must(d.answer(started(d, master), tick))
	}
	// This external, read-only permission probe has its own fixture control. A permit has
	// no route to mutate its registry. No old private key is needed by recovering devices.
	controlKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	readRegistry := map[string]bool{fingerprint(controlKey): true}
	if !readRegistry[fingerprint(controlKey)] {
		t.Fatal("Vault read probe positive control failed")
	}
	vaultRead := func(d *device) bool { return readRegistry[fingerprint(d.private.Public().(ed25519.PublicKey))] }

	var rows []observation
	observe := func(label string, d *device, want string, expected counters, action func() error) {
		t.Helper()
		before := v.counts
		oldRead := vaultRead(d)
		err := action()
		outcome := "accepted"
		if err != nil {
			outcome = err.Error()
		}
		after := v.counts
		actual := counters{after.Permits - before.Permits, after.SMS - before.SMS, after.Email - before.Email}
		read := vaultRead(d)
		if actual != expected || outcome != want || oldRead || read {
			t.Fatalf("%s: outcome=%s delta=%+v read=%t/%t", label, outcome, actual, oldRead, read)
		}
		rows = append(rows, observation{label, outcome, actual, oldRead, read})
	}
	issue := func(r response) error { _, err := v.finish(r); return err }
	d := must(freshDevice(v.policy, pin))
	first := must(d.start(v.public, master))
	ch := must(v.begin(first))
	r := must(d.answer(ch, tick))
	var handle string
	observe("A2-positive-proof", d, "accepted", counters{Permits: 1}, func() error { var err error; handle, err = v.finish(r); return err })
	observe("A2-record-permitted-sinks", d, "accepted", counters{SMS: 1, Email: 1}, func() error { return v.recordPermission(handle, r.Tx) })
	observe("previous-success-result", d, "no-live-request", counters{}, func() error { return issue(r) })
	observe("permit-second-use", d, "no-live-permit", counters{}, func() error { return v.recordPermission(handle, r.Tx) })
	// Capture actual boundary field names and assert the exact allowlist. KE1/KE2/KE3
	// use the pinned implementation's RFC binary encoders/decoders.
	wires := map[string][]string{"hello": fields(first), "intent": fields(first.Intent), "verifierToDevice": fields(ch), "deviceToVerifier": fields(r), "transaction": fields(r.Tx)}
	wantFields := map[string][]string{
		"hello":            {"devicePublicKey", "intent", "ke1"},
		"intent":           {"contactGeneration", "deployment", "owner", "purpose", "snapshot", "targetDeployment", "vault"},
		"verifierToDevice": {"ke2", "transaction"},
		"deviceToVerifier": {"devicePublicKey", "deviceSignature", "ke3", "transaction", "transactionMAC"},
		"transaction":      {"contactGeneration", "deployment", "deviceFingerprint", "expiresUnix", "issuedUnix", "owner", "purpose", "request", "snapshot", "targetDeployment", "vault", "verifierFingerprint"},
	}
	if !reflect.DeepEqual(wires, wantFields) {
		t.Fatalf("unexpected wire field inventory: %v", wires)
	}
	for _, frame := range [][]byte{first.KE1, ch.KE2, r.KE3, must(json.Marshal(first)), must(json.Marshal(ch)), must(json.Marshal(r))} {
		if bytes.Contains(frame, master) {
			t.Fatal("clear master input appeared on wire")
		}
	}
	wireLengths := map[string]int{"KE1": len(first.KE1), "KE2": len(ch.KE2), "KE3": len(r.KE3)}
	if wireLengths["KE1"] != 96 || wireLengths["KE2"] != 320 || wireLengths["KE3"] != 64 {
		t.Fatalf("unexpected RFC wire sizes: %v", wireLengths)
	}
	wrong := must(freshDevice(v.policy, pin))
	observe("wrong-current-password", wrong, "client-authentication-failed", counters{}, func() error { _, err := wrong.answer(started(wrong, []byte(rand.Text())), tick); return err })
	other := must(newVerifier(origin, func() time.Time { return tick }))
	unknown := must(freshDevice(v.policy, pin))
	observe("unknown-verifier", unknown, "untrusted-verifier", counters{}, func() error { _, err := unknown.start(other.public, master); return err })
	// An alternate authority can advertise the same public labels but cannot finish
	// the enrolled authority's authenticated exchange with its unrelated key.
	enrollBeforeLoss(other, master)
	observe("unknown-authority-using-known-label", unknown, "client-authentication-failed", counters{}, func() error {
		msg := must(other.begin(must(unknown.start(v.public, master))))
		msg.Tx.Verifier = pin
		_, err := unknown.answer(msg, tick)
		if other.counts != (counters{}) {
			t.Fatal("alternate authority issued a permit or notified a sink")
		}
		return err
	})
	another, newResult := complete()
	newResult.KE3 = bytes.Clone(r.KE3)
	observe("previous-ke3-on-fresh-request", another, "server-authentication-failed", counters{}, func() error { return issue(newResult) })
	diffScope, changedResult := complete()
	changedResult.Tx.Purpose = "other-purpose"
	observe("changed-intent-before-finish", diffScope, "transaction-mismatch", counters{}, func() error { return issue(changedResult) })
	d2, r2 := complete()
	// This device owns a different new private key; the original session tag still matches.
	foreign := must(freshDevice(v.policy, pin))
	r2.PublicKey = foreign.private.Public().(ed25519.PublicKey)
	r2.Signature = ed25519.Sign(foreign.private, boundMessage("device", r2.Tx))
	observe("different-new-key", d2, "device-proof-failed", counters{}, func() error { return issue(r2) })
	d3, r3 := complete()
	r3.Signature[0] ^= 1
	observe("invalid-device-signature", d3, "device-proof-failed", counters{}, func() error { return issue(r3) })
	d4, r4 := complete()
	r4.SessionTag[0] ^= 1
	observe("invalid-session-binding", d4, "session-binding-failed", counters{}, func() error { return issue(r4) })
	d5, r5 := complete()
	v.policy.Generation++
	observe("contact-rotated-before-finish", d5, "stale-contact-generation", counters{}, func() error { return issue(r5) })
	v.policy = origin // isolate the next scenario
	d6, r6 := complete()
	tick = tick.Add(proofTTL)
	observe("finish-at-expiry", d6, "expired", counters{}, func() error { return issue(r6) })
	d7, r7 := complete()
	expiring := must(v.finish(r7))
	tick = tick.Add(proofTTL)
	observe("permit-at-expiry", d7, "expired", counters{}, func() error { return v.recordPermission(expiring, r7.Tx) })
	d8, r8 := complete()
	stale := must(v.finish(r8))
	v.policy.Generation++
	observe("contact-rotated-before-sink", d8, "stale-contact-generation", counters{}, func() error { return v.recordPermission(stale, r8.Tx) })
	v.policy = origin
	oldIntent := origin
	oldIntent.Generation--
	old := must(freshDevice(oldIntent, pin))
	observe("old-generation-at-start", old, "stale-contact-generation", counters{}, func() error {
		one := must(old.start(v.public, master))
		_, err := v.begin(one)
		return err
	})
	old.client.ClearState()

	migration := origin
	migration.Purpose = "migrate-deployment"
	migration.Target = "new-deployment-fixture"
	migration.Snapshot = "S1"
	v.policy = migration
	dm, rm := complete()
	var migrationHandle string
	observe("B-migration-concurrent-finish", dm, "accepted", counters{Permits: 1}, func() error {
		type result struct {
			handle string
			err    error
		}
		gate := make(chan struct{})
		out := make(chan result, 2)
		for range 2 {
			go func() { <-gate; h, err := v.finish(rm); out <- result{h, err} }()
		}
		close(gate)
		denied := 0
		for range 2 {
			reply := <-out
			if reply.err == nil {
				migrationHandle = reply.handle
			} else {
				requireError(t, reply.err, "no-live-request")
				denied++
			}
		}
		if denied != 1 || migrationHandle == "" {
			t.Fatal("concurrent outcomes must include one permit and one refusal")
		}
		return nil
	})
	mutations := []struct {
		name   string
		change func(*transaction)
	}{
		{"owner", func(tx *transaction) { tx.Owner += "-other" }},
		{"deployment", func(tx *transaction) { tx.Deployment += "-other" }},
		{"vault", func(tx *transaction) { tx.Vault += "-other" }},
		{"purpose", func(tx *transaction) { tx.Purpose = "recover-lost-devices" }},
		{"contact-generation", func(tx *transaction) { tx.Generation-- }},
		{"request", func(tx *transaction) { tx.Request += "-other" }},
		{"device", func(tx *transaction) { tx.Device += "-other" }},
		{"verifier", func(tx *transaction) { tx.Verifier += "-other" }},
		{"issued", func(tx *transaction) { tx.Issued-- }},
		{"expiry", func(tx *transaction) { tx.Expires++ }},
		{"target", func(tx *transaction) { tx.Target += "-other" }},
		{"snapshot", func(tx *transaction) { tx.Snapshot = "S0" }},
	}
	for _, m := range mutations {
		changed := rm.Tx
		m.change(&changed)
		observe("permit-wrong-"+m.name, dm, "permit-context-mismatch", counters{}, func() error { return v.recordPermission(migrationHandle, changed) })
	}
	observe("B-record-permitted-sinks", dm, "accepted", counters{SMS: 1, Email: 1}, func() error { return v.recordPermission(migrationHandle, rm.Tx) })
	data := struct {
		Story                string              `json:"story"`
		RunUTC               time.Time           `json:"runStartedUTC"`
		Toolchain            string              `json:"toolchain"`
		Platform             string              `json:"platform"`
		PositiveTransactions []transaction       `json:"positiveTransactions"`
		WireFields           map[string][]string `json:"wireFieldAllowlistChecked"`
		WireSizes            map[string]int      `json:"opaqueMessageBytes"`
		Cases                []observation       `json:"cases"`
	}{"SP02-03", runStarted, runtime.Version(), runtime.GOOS + "/" + runtime.GOARCH, []transaction{r.Tx, rm.Tx}, wires, wireLengths, rows}
	t.Logf("%d observed decisions, new Vault reads=0; migration concurrent finish: 1 issued, 1 denied", len(rows))
	if *evidencePath != "" {
		f := must(os.OpenFile(*evidencePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600))
		encoder := json.NewEncoder(f)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(data); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
