package prooflab

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/bytemare/opaque"
)

// This line protocol connects the existing proof and notification fixtures to the
// local integration harness. Client and authority run in separate test processes.
type wireCommand struct {
	Op                   string
	Public, Registration []byte
	Wrong                bool
	Hello                hello
	Challenge            challenge
	Response             response
	Tx                   transaction
	Channel, Code        string
}

func wireClient(policy scope) func(wireCommand) (any, error) {
	master := []byte(rand.Text())
	var original *opaque.Client
	var public []byte
	var active *device
	return func(c wireCommand) (any, error) {
		switch c.Op {
		case "registration-start":
			public = c.Public
			original = must(configuration().Client())
			msg, err := original.RegistrationInit(master)
			if err != nil {
				return nil, err
			}
			return msg.Serialize(), nil
		case "registration-finish":
			msg, err := original.Deserialize.RegistrationResponse(c.Registration)
			if err != nil || fingerprint(msg.ServerPublicKey) != fingerprint(public) {
				return nil, errors.New("wrong-verifier")
			}
			record, export, err := original.RegistrationFinalize(msg, []byte(policy.Owner), []byte(fingerprint(public)))
			clear(export)
			original.ClearState()
			original = nil
			if err != nil {
				return nil, err
			}
			return record.Serialize(), nil
		case "start":
			active = must(freshDevice(policy, fingerprint(public)))
			input := master
			if c.Wrong {
				input = []byte(rand.Text())
				defer clear(input)
			}
			return active.start(public, input)
		case "answer":
			if active == nil {
				return nil, errors.New("no-device")
			}
			return active.answer(c.Challenge, time.Now())
		}
		return nil, errors.New("unknown-client-operation")
	}
}

func wireAuthority(policy scope) func(wireCommand) (any, error) {
	v := must(newVerifier(policy, time.Now))
	contacts := struct {
		Owner    string `json:"ownerId"`
		Vault    string `json:"vaultId"`
		Current  int    `json:"currentVersion"`
		Bindings []struct {
			Version    int
			SMS, Email string
		}
	}{}
	if err := json.Unmarshal(must(os.ReadFile("../../../test-fixtures/vault-history/snapshots/contact-authority.json")), &contacts); err != nil {
		panic(err)
	}
	binding := noticeBinding{Owner: contacts.Owner, Vault: contacts.Vault, Generation: contacts.Current}
	for _, b := range contacts.Bindings {
		if b.Version == binding.Generation {
			binding.SMS, binding.Email = b.SMS, b.Email
		}
	}
	if binding.Owner != policy.Owner || binding.Vault != policy.Vault || binding.Generation != policy.Generation || binding.SMS == "" || binding.Email == "" {
		panic("missing current contact binding")
	}
	flow := newNoticeFlow(v, binding)
	id := []byte(rand.Text())
	return func(c wireCommand) (any, error) {
		switch c.Op {
		case "public":
			return v.public, nil
		case "register":
			msg, err := v.pake.Deserialize.RegistrationRequest(c.Registration)
			if err != nil {
				return nil, err
			}
			r, err := v.pake.RegistrationResponse(msg, id, nil)
			if err != nil {
				return nil, err
			}
			return r.Serialize(), nil
		case "install":
			r, err := v.pake.Deserialize.RegistrationRecord(c.Registration)
			if err != nil {
				return nil, err
			}
			v.record = &opaque.ClientRecord{RegistrationRecord: r, CredentialIdentifier: id, ClientIdentity: []byte(policy.Owner)}
			return true, nil
		case "begin":
			return v.begin(c.Hello)
		case "finish":
			handle, err := v.finish(c.Response)
			if err != nil {
				return nil, err
			}
			err = flow.dispatch(handle, c.Response.Tx)
			return c.Response.Tx, err
		case "recipient":
			box := &flow.sms
			if c.Channel == "email" {
				box = &flow.email
			} else if c.Channel != "sms" {
				return nil, errors.New("unknown-channel")
			}
			message, ok := box.messages[c.Tx.Request]
			if !ok || message.tx != c.Tx {
				return nil, errors.New("no-message")
			}
			return message.code, nil
		case "confirm":
			return true, flow.confirm(c.Tx, c.Channel, c.Code)
		case "continue":
			return true, flow.continueOnce(c.Tx)
		case "observe":
			continued := 0
			for _, r := range flow.requests {
				if r.continued {
					continued++
				}
			}
			return map[string]int{"sms": len(flow.sms.deliveries), "email": len(flow.email.deliveries), "continued": continued, "permits": v.counts.Permits}, nil
		}
		return nil, errors.New("unknown-authority-operation")
	}
}

func TestIntegrationWire(t *testing.T) {
	role := os.Getenv("KAGISHIRO_TEST_WIRE_ROLE")
	if role == "" {
		t.Skip("driven by the local integration runner")
	}
	policy := scope{Owner: "owner-fixture", Deployment: "deploy-fixture", Vault: "vault-fixture", Purpose: "recover-lost-devices", Generation: 2}
	var step func(wireCommand) (any, error)
	switch role {
	case "client":
		step = wireClient(policy)
	case "authority":
		step = wireAuthority(policy)
	default:
		t.Fatal("unknown role")
	}
	reader := bufio.NewScanner(os.Stdin)
	writer := json.NewEncoder(os.Stdout)
	for reader.Scan() {
		var c wireCommand
		if err := json.Unmarshal(reader.Bytes(), &c); err != nil {
			t.Fatal("invalid local command")
		}
		value, err := step(c)
		reply := map[string]any{"accepted": true, "value": value}
		if err != nil {
			reply = map[string]any{"accepted": false, "reason": err.Error()}
		}
		if err := writer.Encode(reply); err != nil {
			t.Fatal(err)
		}
	}
	if err := reader.Err(); err != nil {
		t.Fatal(err)
	}
}
