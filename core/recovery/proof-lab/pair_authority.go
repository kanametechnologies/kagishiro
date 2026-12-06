//go:build !js

package prooflab

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"github.com/bytemare/opaque"
	"os"
	"path/filepath"
	"time"
)

type PairAuthority struct {
	v     *verifier
	flow  *noticeFlow
	file  string
	saved struct {
		Scope                   scope
		Key, Credential, Record []byte
	}
}

func (p *PairAuthority) persist() error {
	data, err := json.Marshal(p.saved)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(p.file), ".verifier-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), p.file); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(p.file))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func NewPairAuthority(path string, intent scope, sms, email string) (*PairAuthority, error) {
	v, err := newVerifier(intent, time.Now)
	if err != nil {
		return nil, err
	}
	p := &PairAuthority{v: v, file: path}
	bytes, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		p.saved.Scope = intent
		p.saved.Key = v.pake.ServerKeyMaterial.Encode()
		p.saved.Credential = []byte(rand.Text())
		if err = p.persist(); err != nil {
			return nil, err
		}
	} else {
		if err != nil {
			return nil, err
		}
		if err = json.Unmarshal(bytes, &p.saved); err != nil {
			return nil, err
		}
		if p.saved.Scope != intent {
			return nil, errors.New("persisted-scope-mismatch")
		}
		key, err := configuration().DecodeServerKeyMaterial(p.saved.Key)
		if err != nil {
			return nil, err
		}
		if err = v.pake.SetKeyMaterial(key); err != nil {
			return nil, err
		}
		v.public = key.PublicKeyBytes
		if p.saved.Record != nil {
			if err = p.record(p.saved.Record); err != nil {
				return nil, err
			}
		}
	}
	p.flow = newNoticeFlow(v, noticeBinding{Owner: intent.Owner, Vault: intent.Vault, Generation: intent.Generation, SMS: sms, Email: email})
	return p, nil
}

func (p *PairAuthority) record(raw []byte) error {
	r, e := p.v.pake.Deserialize.RegistrationRecord(raw)
	if e != nil {
		return e
	}
	p.v.record = &opaque.ClientRecord{RegistrationRecord: r, CredentialIdentifier: p.saved.Credential, ClientIdentity: []byte(p.saved.Scope.Owner)}
	return nil
}

// The calling local application serializes this private pipe; it authenticates setup with the enrolled Owner.
func (p *PairAuthority) Step(c PairCommand) (any, error) {
	v, f := p.v, p.flow
	switch c.Op {
	case "public":
		return v.public, nil
	case "register":
		if v.record != nil {
			return nil, errors.New("already-enrolled")
		}
		one, err := v.pake.Deserialize.RegistrationRequest(c.Registration)
		if err != nil {
			return nil, err
		}
		two, err := v.pake.RegistrationResponse(one, p.saved.Credential, nil)
		if err != nil {
			return nil, err
		}
		return two.Serialize(), nil
	case "install":
		if v.record != nil {
			return nil, errors.New("already-enrolled")
		}
		if err := p.record(c.Registration); err != nil {
			return nil, err
		}
		p.saved.Record = c.Registration
		if err := p.persist(); err != nil {
			p.saved.Record = nil
			v.record = nil
			return nil, err
		}
		return true, nil
	case "begin":
		return v.begin(c.Hello)
	case "finish":
		r := c.Response
		if len(r.PublicKey) != ed25519.PublicKeySize || !ed25519.Verify(r.PublicKey, pairKeys(r.Tx, c.Keys), c.Binding) {
			return nil, errors.New("key-binding")
		}
		handle, err := v.finish(r)
		if err != nil {
			return nil, err
		}
		if err = f.dispatch(handle, r.Tx); err != nil {
			return nil, err
		}
		// Hand off to the two local recipient services, discarding delivery buffers in the verifier.
		sms, email := f.sms.messages[r.Tx.Request].code, f.email.messages[r.Tx.Request].code
		delete(f.sms.messages, r.Tx.Request)
		delete(f.email.messages, r.Tx.Request)
		f.sms.deliveries = nil
		f.email.deliveries = nil
		return map[string]string{"sms": sms, "email": email}, nil
	case "confirm":
		return true, f.confirm(c.Tx, c.Channel, c.Code)
	}
	return nil, errors.New("unknown-operation")
}
