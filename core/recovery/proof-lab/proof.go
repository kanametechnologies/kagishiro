// Package prooflab implements the local SP02-03 pre-notification proof experiment.
package prooflab

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/bytemare/opaque"
)

const proofTTL = 90 * time.Second

type scope struct {
	Owner      string `json:"owner"`
	Deployment string `json:"deployment"`
	Vault      string `json:"vault"`
	Purpose    string `json:"purpose"`
	Generation int    `json:"contactGeneration"`
	Target     string `json:"targetDeployment"`
	Snapshot   string `json:"snapshot"`
}

type transaction struct {
	scope
	Request  string `json:"request"`
	Device   string `json:"deviceFingerprint"`
	Verifier string `json:"verifierFingerprint"`
	Issued   int64  `json:"issuedUnix"`
	Expires  int64  `json:"expiresUnix"`
}

type hello struct {
	Intent    scope  `json:"intent"`
	PublicKey []byte `json:"devicePublicKey"`
	KE1       []byte `json:"ke1"`
}

type challenge struct {
	Tx  transaction `json:"transaction"`
	KE2 []byte      `json:"ke2"`
}

type response struct {
	Tx         transaction `json:"transaction"`
	KE3        []byte      `json:"ke3"`
	PublicKey  []byte      `json:"devicePublicKey"`
	Signature  []byte      `json:"deviceSignature"`
	SessionTag []byte      `json:"transactionMAC"`
}

func configuration() *opaque.Configuration {
	conf := opaque.DefaultConfiguration()
	conf.Context = []byte("Kagishiro/SP02-03/pre-notification/v1")
	return conf
}

func fingerprint(public []byte) string {
	digest := sha256.Sum256(public)
	return hex.EncodeToString(digest[:])
}

// The fixed-field struct contains only strings and integers; no maps or optional fields.
func boundMessage(domain string, tx transaction) []byte {
	wire, err := json.Marshal(tx)
	if err != nil {
		panic(err)
	}
	return append([]byte("Kagishiro/SP02-03/"+domain+"/v1\x00"), wire...)
}

func sessionTag(session []byte, tx transaction) []byte {
	mac := hmac.New(sha256.New, session)
	mac.Write(boundMessage("transaction", tx))
	return mac.Sum(nil)
}

type device struct {
	client  *opaque.Client
	private ed25519.PrivateKey
	intent  scope
	pin     string
}

func freshDevice(intent scope, pin string) (*device, error) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	client, err := configuration().Client()
	if err != nil {
		return nil, err
	}
	return &device{client, private, intent, pin}, nil
}

// Pin and user intent come from the pre-disaster trusted configuration.
func (d *device) start(advertised []byte, password []byte) (hello, error) {
	if fingerprint(advertised) != d.pin {
		return hello{}, errors.New("untrusted-verifier")
	}
	first, err := d.client.GenerateKE1(password)
	if err != nil {
		return hello{}, err
	}
	return hello{d.intent, d.private.Public().(ed25519.PublicKey), first.Serialize()}, nil
}

func (d *device) answer(ch challenge, now time.Time) (response, error) {
	defer d.client.ClearState()
	public := d.private.Public().(ed25519.PublicKey)
	if ch.Tx.scope != d.intent || ch.Tx.Verifier != d.pin || ch.Tx.Device != fingerprint(public) {
		return response{}, errors.New("client-intent-mismatch")
	}
	if !live(ch.Tx, now) {
		return response{}, errors.New("expired")
	}
	second, err := d.client.Deserialize.KE2(ch.KE2)
	if err != nil {
		return response{}, err
	}
	third, session, export, err := d.client.GenerateKE3(second, []byte(d.intent.Owner), []byte(d.pin))
	defer clear(session)
	defer clear(export)
	if err != nil {
		return response{}, errors.New("client-authentication-failed")
	}
	return response{ch.Tx, third.Serialize(), public, ed25519.Sign(d.private, boundMessage("device", ch.Tx)), sessionTag(session, ch.Tx)}, nil
}

func live(tx transaction, now time.Time) bool {
	return tx.Issued <= now.Unix() && now.Unix() < tx.Expires && tx.Expires-tx.Issued == int64(proofTTL/time.Second)
}

type pending struct {
	tx    transaction
	state *opaque.ServerOutput
}

func (p pending) clear() {
	clear(p.state.ClientMAC)
	clear(p.state.SessionSecret)
}

type counters struct {
	Permits int `json:"permits"`
	SMS     int `json:"smsSink"`
	Email   int `json:"emailSink"`
}

// All verifier state is local to this independent authority, including the contact generation.
// It has no Vault read/grant API or recovery package.
type verifier struct {
	mu      sync.Mutex
	pake    *opaque.Server
	record  *opaque.ClientRecord
	public  []byte
	policy  scope
	now     func() time.Time
	pending map[string]pending
	permits map[string]transaction
	counts  counters
}

func newVerifier(policy scope, now func() time.Time) (*verifier, error) {
	conf := configuration()
	server, err := conf.Server()
	if err != nil {
		return nil, err
	}
	private, public := conf.KeyGen()
	key := public.Encode()
	err = server.SetKeyMaterial(&opaque.ServerKeyMaterial{
		Identity: []byte(fingerprint(key)), PublicKeyBytes: key, PrivateKey: private, OPRFGlobalSeed: conf.GenerateOPRFSeed(),
	})
	if err != nil {
		return nil, err
	}
	return &verifier{pake: server, public: key, policy: policy, now: now, pending: make(map[string]pending), permits: make(map[string]transaction)}, nil
}

func (v *verifier) current(tx transaction) error {
	if !live(tx, v.now()) {
		return errors.New("expired")
	}
	if tx.Generation != v.policy.Generation {
		return errors.New("stale-contact-generation")
	}
	if tx.scope != v.policy || tx.Verifier != fingerprint(v.public) {
		return errors.New("scope-mismatch")
	}
	return nil
}

func (v *verifier) begin(h hello) (challenge, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if h.Intent.Generation != v.policy.Generation {
		return challenge{}, errors.New("stale-contact-generation")
	}
	if h.Intent != v.policy || len(h.PublicKey) != ed25519.PublicKeySize {
		return challenge{}, errors.New("scope-mismatch")
	}
	if v.record == nil {
		return challenge{}, errors.New("owner-not-enrolled")
	}
	for id, p := range v.pending {
		if v.current(p.tx) != nil {
			p.clear()
			delete(v.pending, id)
		}
	}
	for token, tx := range v.permits {
		if v.current(tx) != nil {
			delete(v.permits, token)
		}
	}
	one, err := v.pake.Deserialize.KE1(h.KE1)
	if err != nil {
		return challenge{}, err
	}
	two, state, err := v.pake.GenerateKE2(one, v.record)
	if err != nil {
		return challenge{}, err
	}
	now := v.now()
	tx := transaction{scope: h.Intent, Request: rand.Text(), Device: fingerprint(h.PublicKey), Verifier: fingerprint(v.public), Issued: now.Unix(), Expires: now.Add(proofTTL).Unix()}
	v.pending[tx.Request] = pending{tx, state}
	return challenge{tx, two.Serialize()}, nil
}

func (v *verifier) finish(r response) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	p, ok := v.pending[r.Tx.Request]
	if !ok {
		return "", errors.New("no-live-request")
	}
	delete(v.pending, r.Tx.Request)
	defer p.clear()
	if err := v.current(p.tx); err != nil {
		return "", err
	}
	if p.tx != r.Tx {
		return "", errors.New("transaction-mismatch")
	}
	three, err := v.pake.Deserialize.KE3(r.KE3)
	if err != nil || v.pake.LoginFinish(three, p.state.ClientMAC) != nil {
		return "", errors.New("server-authentication-failed")
	}
	if !hmac.Equal(r.SessionTag, sessionTag(p.state.SessionSecret, p.tx)) {
		return "", errors.New("session-binding-failed")
	}
	if len(r.PublicKey) != ed25519.PublicKeySize || fingerprint(r.PublicKey) != p.tx.Device ||
		!ed25519.Verify(r.PublicKey, boundMessage("device", p.tx), r.Signature) {
		return "", errors.New("device-proof-failed")
	}
	handle := rand.Text()
	v.permits[handle] = p.tx
	v.counts.Permits++
	return handle, nil
}

// This is the experiment's local notification boundary: two observable counters only.
// The opaque internal handle is never returned to the recovering device.
func (v *verifier) recordPermission(handle string, expected transaction) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	tx, ok := v.permits[handle]
	if !ok {
		return errors.New("no-live-permit")
	}
	if err := v.current(tx); err != nil {
		delete(v.permits, handle)
		return err
	}
	if tx != expected {
		return errors.New("permit-context-mismatch")
	}
	delete(v.permits, handle)
	v.counts.SMS++
	v.counts.Email++
	return nil
}
