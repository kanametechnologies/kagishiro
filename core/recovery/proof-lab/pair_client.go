package prooflab

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"github.com/bytemare/opaque"
	"time"
)

// Both the browser and authority use these fixed, non-optional scope fields.
// The second signature binds the browser's two actual resident keys to the PAKE device.
type PairScope = scope
type PairCommand struct {
	Op                             string
	Scope                          PairScope
	Public, Registration, Password []byte
	Keys                           string
	Hello                          hello
	Challenge                      challenge
	Response                       response
	Binding                        []byte
	Channel, Code                  string
	Tx                             transaction
}

func pairKeys(tx transaction, keys string) []byte {
	msg, _ := json.Marshal([]any{"Kagishiro/pair-keys/v1", tx, keys})
	return msg
}

// One instance per trusted browser page. Secrets and ephemeral PAKE state stay in that page.
type PairClient struct {
	original *opaque.Client
	active   *device
	keys     string
}

func (p *PairClient) Step(c PairCommand) (any, error) {
	defer clear(c.Password)
	switch c.Op {
	case "register-start":
		client, err := configuration().Client()
		if err != nil {
			return nil, err
		}
		p.original = client
		one, err := client.RegistrationInit(c.Password)
		if err != nil {
			return nil, err
		}
		return one.Serialize(), nil
	case "register-finish":
		if p.original == nil {
			return nil, errors.New("no-registration")
		}
		defer p.original.ClearState()
		two, err := p.original.Deserialize.RegistrationResponse(c.Registration)
		if err != nil || fingerprint(two.ServerPublicKey) != fingerprint(c.Public) {
			return nil, errors.New("wrong-verifier")
		}
		record, export, err := p.original.RegistrationFinalize(two, []byte(c.Scope.Owner), []byte(fingerprint(c.Public)))
		clear(export)
		p.original = nil
		if err != nil {
			return nil, err
		}
		return record.Serialize(), nil
	case "begin":
		if len(c.Keys) != 64 {
			return nil, errors.New("key-binding")
		}
		d, err := freshDevice(c.Scope, fingerprint(c.Public))
		if err != nil {
			return nil, err
		}
		p.active = d
		p.keys = c.Keys
		return d.start(c.Public, c.Password)
	case "answer":
		d := p.active
		p.active = nil
		if d == nil {
			return nil, errors.New("no-start")
		}
		defer clear(d.private)
		out, err := d.answer(c.Challenge, time.Now())
		if err != nil {
			return nil, err
		}
		return map[string]any{"response": out, "binding": ed25519.Sign(d.private, pairKeys(out.Tx, p.keys))}, nil
	}
	return nil, errors.New("unknown-operation")
}
