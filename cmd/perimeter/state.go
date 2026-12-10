package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SherClockHolmes/webpush-go"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/config"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/connections"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/format"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/migrate"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/sandbox"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/credential"
	"github.com/tinfoilsh/confidential-agent-monitor/core"
	"github.com/tinfoilsh/confidential-agent-monitor/core/admission"
	"github.com/tinfoilsh/confidential-agent-monitor/core/approval"
	"github.com/tinfoilsh/confidential-agent-monitor/core/certificates"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/identity"
	"github.com/tinfoilsh/confidential-agent-monitor/core/sealedlog"
	"github.com/tinfoilsh/confidential-agent-monitor/core/transport/noisetransport"
	"gocloud.dev/blob"
	"gocloud.dev/gcerrors"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sync/semaphore"
)

const (
	caName               = "perimeter dev CA"
	caLifetime           = 10 * 365 * 24 * time.Hour
	leafLifetime         = 24 * time.Hour
	leafBackdate         = time.Hour
	connectorOpenTimeout = time.Minute
	signInClient         = "Perimeter"
	// Events being decided hold at most this many bytes; each costs several times its size while decoded.
	eventBudgetBytes = 128 << 20
	// An identity holds at most this many streams open, over all of its SSH connections.
	maxIdentityStreams      = 128
	unlockAttribute         = "unlock"
	unlockSlotPrefix        = "unlock/"
	unlockEndorsementPrefix = "tinfoil perimeter unlock key v1\x00"
)

var signInLimits = credential.SignInLimits{Timeout: 30 * time.Second, Lifetime: 10 * time.Minute, MaxDeviceExpiry: 24 * time.Hour, MaxDeviceInterval: 3600,
	MaxResponseBytes: 1 << 20, MaxClientIDBytes: 512}

var auditLimits = sealedlog.Limits{FlushInterval: time.Minute, WriteTimeout: 30 * time.Second, SegmentBytes: 8 << 20, MaxBacklog: 64 << 20, PageRecords: 200}

var errOwner error = httpError{errors.New("invalid owner secret"), http.StatusUnauthorized}

var errNotAdmin = httpError{errors.New("the Perimeter's owner has not made this key an admin"), http.StatusForbidden}

// When both locks are needed, writeMu is taken before mu.
type state struct {
	bucket     *blob.Bucket
	life       context.Context
	flushing   sync.WaitGroup
	mu         sync.Mutex
	writeMu    sync.Mutex
	doc        format.Document
	storageKey []byte
	hostID     string
	sealer     sealedlog.Sealer
	audit      *sealedlog.Log
	settings   atomic.Pointer[settings]
	table      *core.Table
	routes     sandbox.Forwarder
	relays     *http.Transport
	identities identity.Registry
	admissions admission.Set[*stream]
	records    *approval.Records[*record]
	signIns    *credential.SignIns
	events     *semaphore.Weighted
	streams    map[string]int
}

type held struct{ *state }

func newState(life context.Context, bucket *blob.Bucket) *state {
	s := &state{bucket: bucket, life: life, signIns: credential.NewSignIns(signInLimits, signInClient), events: semaphore.NewWeighted(eventBudgetBytes), streams: map[string]int{}}
	s.relays = s.routes.Transport()
	s.admissions.L = &s.mu
	s.records = approval.NewRecords(&s.mu, maxRecords, func(r *record) bool { return r.State == format.RecordPending })
	s.table = core.New(s.reaches, s.admit, selectTarget, connectorOpenTimeout)
	return s
}

func (s *state) generation() (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.doc.Generation, s.settings.Load() != nil
}

func (s *state) snapshot() (format.Document, *settings) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.doc, s.settings.Load()
}

func (s *state) locked(fn func(held)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(held{s})
}

func writeLocked[T any](s *state, fn func(format.Document, *settings) (T, error)) (T, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return fn(s.snapshot())
}

func (s held) commit(ctx context.Context, next format.Document) error {
	next.Generation++
	if err := format.Save(ctx, s.bucket, s.sealer, next); err != nil {
		return err
	}
	s.doc = next
	return nil
}

func (s held) unlocked(fn func()) {
	s.mu.Unlock()
	defer s.mu.Lock()
	fn()
}

func (s held) matchesStorageKey(key []byte) bool {
	return subtle.ConstantTimeCompare(key, s.storageKey) == 1
}

func (s *state) unlock(ctx context.Context, key []byte, minimum uint64, admits func(*config.Config) bool) (bool, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if !acceptsPassphrase && len(key) != sealedlog.KeyBytes {
		return false, errOwner
	}
	h := held{s}

	s.mu.Lock()
	unlocked := s.settings.Load() != nil
	var err error
	if unlocked && !h.matchesStorageKey(key) {
		err = errOwner
	} else if unlocked && s.doc.Generation < minimum {
		err = fmt.Errorf("live generation %d is older than %d", s.doc.Generation, minimum)
	}
	s.mu.Unlock()
	if unlocked || err != nil {
		return false, err
	}

	var migration *migrate.Migration
	doc, sealer, initialized, err := format.Load(ctx, s.bucket, key, minimum, func(plain []byte) (upgraded []byte, err error) {
		upgraded, migration, err = migrate.Document[requestFacts](plain)
		return upgraded, err
	})
	if errors.Is(err, sealedlog.ErrInvalidSecret) {
		err = errOwner
	}
	if err != nil {
		return false, err
	}
	authority, err := ensureAuthority(&doc.Keys)
	if err != nil {
		return false, err
	}
	if doc.Keys.PushPrivateKey == "" {
		if doc.Keys.PushPrivateKey, doc.Keys.PushPublicKey, err = webpush.GenerateVAPIDKeys(); err != nil {
			return false, err
		}
	}
	hostID, err := credential.Thumbprint(authority.Leaf.PublicKey)
	if err != nil {
		return false, err
	}
	signer := sshHostKey
	if signer == nil {
		if signer, err = ensureHostKey(&doc.Keys); err != nil {
			return false, err
		}
	}
	source := doc.Policy
	if policyFile != "" {
		file, err := os.ReadFile(policyFile)
		if err != nil {
			return false, err
		}
		source = string(file)
	}
	cfg, err := config.Load(source, s.presetLoader(ctx, sealer), connections.Operations)
	if err != nil {
		return false, err
	}
	if admits != nil && !admits(cfg) {
		return false, errNotAdmin
	}
	plan, err := s.prepareSettings(ctx, cfg, source, rebuildAll, nil, authority, signer)
	if err != nil {
		return false, err
	}

	s.mu.Lock()
	s.doc, s.hostID = doc, hostID
	s.storageKey, s.sealer = bytes.Clone(key), sealer
	s.audit = sealedlog.New(format.Storage(s.bucket), auditPrefix, auditLimits, sealer.Seal, sealer.Open,
		func(err error) { log.Printf("audit: %v", err) })
	err = h.commitSettings(context.WithoutCancel(ctx), plan, nil)
	if err != nil {
		s.doc, s.hostID = format.Document{}, ""
		s.storageKey, s.sealer, s.audit = nil, sealedlog.Sealer{}, nil
	} else {
		s.flushing.Go(func() { s.audit.Run(s.life) })
		h.auditOwnerCall(facts.Observation{Title: "Unlock"}, nil)
		if migration != nil {
			h.auditOwnerCall(facts.Observation{Title: "Migrated policy", Details: map[string]any{"policy": policyDiff{SourceDiff: sourceDiff(migration.Policy, plan.source)},
				"notices": migration.Notices}}, nil)
		}
	}
	s.mu.Unlock()
	if err != nil {
		return false, err
	}
	s.table.Start()
	return initialized, nil
}

// The bucket is untrusted, so a slot counts only with the owner's signature.
func (s *state) unlockSlot(ctx context.Context, o *owner, fingerprint string) ([]byte, error) {
	raw, err := s.bucket.ReadAll(ctx, unlockSlotPrefix+fingerprint)
	if err == nil && noisetransport.Signed(o.publicKey, unlockEndorsementPrefix)([]byte(fingerprint), raw) != nil {
		err = errNotAdmin
	}
	return raw, err
}

// An admin's first unlock key gets a slot sealing the state key under it; the slot opens only while the stored policy still holds its signature.
func (s *state) unlockAs(ctx context.Context, o *owner, fingerprint string, in unlockInput) error {
	defer clear(in.StorageKey)
	if len(in.StorageKey) != sealedlog.KeyBytes {
		return errOwner
	}
	wrapper, err := sealedlog.NewSealer(in.StorageKey)
	if err != nil {
		return err
	}
	var slot struct {
		Signature json.RawMessage `json:"signature"`
		Wrapped   []byte          `json:"wrapped"`
	}
	name := unlockSlotPrefix + fingerprint
	raw, err := s.unlockSlot(ctx, o, fingerprint)
	if gcerrors.Code(err) == gcerrors.NotFound {
		err = errLocked
		s.locked(func(h held) {
			if st := h.settings.Load(); st != nil {
				p, _ := st.Config.Principal(fingerprint)
				slot.Signature, slot.Wrapped = p.Attributes[unlockAttribute], wrapper.Seal(name, h.storageKey)
				raw, _ = json.Marshal(slot)
				err = errNotAdmin
				if noisetransport.Signed(o.publicKey, unlockEndorsementPrefix)([]byte(fingerprint), raw) == nil {
					err = s.bucket.WriteAll(ctx, name, raw, nil)
					h.auditOwnerCall(facts.Observation{Title: "Enroll an unlock key", Details: map[string]any{"identity": p.Name}}, err)
				}
			}
		})
	}
	if err == nil {
		err = json.Unmarshal(raw, &slot)
	}
	if err != nil {
		return err
	}
	stateKey, err := wrapper.Open(name, slot.Wrapped)
	if err != nil {
		return errOwner
	}
	defer clear(stateKey)
	_, err = s.unlock(ctx, stateKey, in.Generation, func(cfg *config.Config) bool {
		p, _ := cfg.Principal(fingerprint)
		return bytes.Equal(p.Attributes[unlockAttribute], slot.Signature)
	})
	return err
}

// A locked Perimeter knows no identity, so an admin's session takes its unlock key before it serves the identity.
func (s *state) memberAPI(ctx context.Context, end func(), o *owner, fingerprint string) http.Handler {
	admin := sync.OnceValue(func() http.Handler { return s.identityAdmin(ctx, end, fingerprint, "", true) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/unlock" {
			var in unlockInput
			err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxDocumentBytes)).Decode(&in)
			if err == nil {
				err = s.unlockAs(r.Context(), o, fingerprint, in)
			}
			if err != nil {
				fail(w, err)
				return
			}
			// The reply is the admin's own read of the overview, decided like any other.
			r = r.Clone(r.Context())
			r.Method, r.URL.Path = http.MethodGet, "/"
		}
		if s.settings.Load() == nil {
			fail(w, errLocked)
			return
		}
		admin().ServeHTTP(w, r)
	})
}

func (s *state) close() {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.table.Close()
	s.flushing.Wait()
}

func (s *state) acceptsStorageKey(key []byte) bool {
	if len(key) < sealedlog.MinSecretBytes || len(key) > sealedlog.MaxSecretBytes {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings.Load() == nil || held{s}.matchesStorageKey(key)
}

func ensureAuthority(keys *format.Keys) (*certificates.Authority, error) {
	if keys.CACert == "" {
		created, err := certificates.NewAuthority(caName, caLifetime)
		if err != nil {
			return nil, err
		}
		keys.CACert, keys.CAKey = created.PEM()
	}
	return certificates.LoadAuthority(keys.CACert, keys.CAKey)
}

func ensureHostKey(keys *format.Keys) (ssh.Signer, error) {
	if keys.HostKey == "" {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		block, err := ssh.MarshalPrivateKey(private, "")
		if err != nil {
			return nil, err
		}
		keys.HostKey = string(pem.EncodeToMemory(block))
	}
	return ssh.ParsePrivateKey([]byte(keys.HostKey))
}

func (s *state) hostKey() ssh.Signer {
	if st := s.settings.Load(); st != nil {
		return st.hostKey
	}
	return sshHostKey
}
