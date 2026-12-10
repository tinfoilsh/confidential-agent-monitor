package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"maps"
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
	"github.com/tinfoilsh/confidential-agent-monitor/connector/worker"
	"github.com/tinfoilsh/confidential-agent-monitor/core"
	"github.com/tinfoilsh/confidential-agent-monitor/core/admission"
	"github.com/tinfoilsh/confidential-agent-monitor/core/approval"
	"github.com/tinfoilsh/confidential-agent-monitor/core/certificates"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/identity"
	"github.com/tinfoilsh/confidential-agent-monitor/core/sealedlog"
	"gocloud.dev/blob"
	"gocloud.dev/gcerrors"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sync/semaphore"
	"golang.org/x/time/rate"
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
	// The heap may grow to twice its live bytes within a limit of half the memory, so admitted bytes stay under a quarter.
	memoryBudgetDivisor = 4
	defaultMemoryLimit  = 2 << 30
	// An open stream holds relay buffers here, its share of a worker, and what x/crypto/ssh lets the agent send unread.
	streamBytes      = 192<<10 + sshChannelWindow
	sshChannelWindow = 2 << 20
	// A stream waiting for room holds its goroutine and x/crypto/ssh's channel state.
	waitingStreamBytes = 8 << 10
	unlockAttribute    = "unlock"
	unlockSlotPrefix   = "unlock/"
	unlockSlotNameInfo = "tinfoil perimeter unlock slot name v1"
	unlockSlotKeyInfo  = "tinfoil perimeter unlock slot key v1"
	// Unlocks with an admin's key, from every session together, refill at this interval up to a burst.
	unlockAttemptInterval = time.Second
	unlockAttemptBurst    = 10
)

var signInLimits = credential.SignInLimits{Timeout: 30 * time.Second, Lifetime: 10 * time.Minute, MaxDeviceExpiry: 24 * time.Hour, MaxDeviceInterval: 3600,
	MaxResponseBytes: 1 << 20, MaxClientIDBytes: 512}

var auditLimits = sealedlog.Limits{FlushInterval: time.Minute, WriteTimeout: 30 * time.Second, SegmentBytes: 8 << 20, MaxBacklog: 64 << 20, PageRecords: 200}

var errOwner error = httpError{errors.New("invalid owner secret"), http.StatusUnauthorized}

var errNotAdmin = httpError{errors.New("the Perimeter's owner has not made this key an admin"), http.StatusForbidden}

var errTooManyUnlocks = httpError{errors.New("too many unlock attempts; try again shortly"), http.StatusTooManyRequests}

var errUnlockEnrolled = httpError{errors.New("this key already has an unlock key; the owner must make it an admin again to replace it"), http.StatusConflict}

var errUnlockOwner = httpError{errors.New("only the Perimeter's owner changes which keys may unlock it"), http.StatusForbidden}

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
	// Open streams wait on standing and worker events on flow, so neither wait holds what the other needs.
	standing, waiting, flow *semaphore.Weighted
	unlocks                 *rate.Limiter
}

type held struct{ *state }

func newState(life context.Context, bucket *blob.Bucket, budget int64) *state {
	s := &state{bucket: bucket, life: life, signIns: credential.NewSignIns(signInLimits, signInClient), events: semaphore.NewWeighted(eventBudgetBytes),
		unlocks:  rate.NewLimiter(rate.Every(unlockAttemptInterval), unlockAttemptBurst),
		standing: semaphore.NewWeighted(budget * 11 / 16), waiting: semaphore.NewWeighted(budget / 16),
		flow: semaphore.NewWeighted(max(budget/4, worker.MaxMessage))}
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

func (s *state) unlock(ctx context.Context, key []byte, minimum uint64, admits func(format.Document, *config.Config) bool) (bool, error) {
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
	if admits != nil && !admits(doc, cfg) {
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

func mayUnlock(attributes map[string]json.RawMessage) bool {
	var admin bool
	return json.Unmarshal(attributes[unlockAttribute], &admin) == nil && admin
}

func unlockKeys(cfg *config.Config) map[string]bool {
	keys := map[string]bool{}
	for _, id := range cfg.Identities {
		if mayUnlock(id.Attributes) {
			keys[id.Key] = true
		}
	}
	return keys
}

// A slot's name and key both derive from the admin's unlock key, so the bucket learns neither who holds a slot nor what opens it.
func unlockSlot(unlockKey []byte) (string, sealedlog.Sealer, error) {
	name, err := hkdf.Key(sha256.New, unlockKey, nil, unlockSlotNameInfo, sha256.Size)
	if err != nil {
		return "", sealedlog.Sealer{}, err
	}
	key, err := hkdf.Key(sha256.New, unlockKey, nil, unlockSlotKeyInfo, sealedlog.KeyBytes)
	if err != nil {
		return "", sealedlog.Sealer{}, err
	}
	defer clear(key)
	wrapper, err := sealedlog.NewSealer(key)
	return unlockSlotPrefix + hex.EncodeToString(name), wrapper, err
}

// Anyone may try an unlock key. It works only if it opens a slot sealed to the session's key, the disk key inside opens the state, and that state still records the slot and lets the session's key unlock.
func (s *state) unlockAs(ctx context.Context, fingerprint string, in unlockInput) error {
	defer clear(in.StorageKey)
	if len(in.StorageKey) != sealedlog.KeyBytes {
		return errOwner
	}
	name, wrapper, err := unlockSlot(in.StorageKey)
	if err != nil {
		return err
	}
	if _, unlocked := s.generation(); unlocked {
		return s.enrollUnlock(ctx, fingerprint, name, wrapper)
	}
	if !s.unlocks.Allow() {
		return errTooManyUnlocks
	}
	sealed, err := s.bucket.ReadAll(ctx, name)
	if err != nil {
		if gcerrors.Code(err) != gcerrors.NotFound {
			log.Printf("unlock slot: %v", err)
		}
		return errOwner
	}
	stateKey, err := wrapper.Open(fingerprint, sealed)
	if err != nil {
		return errOwner
	}
	defer clear(stateKey)
	if _, err = s.unlock(ctx, stateKey, in.Generation, func(doc format.Document, cfg *config.Config) bool {
		p, _ := cfg.Principal(fingerprint)
		return doc.UnlockSlots[fingerprint] == name && mayUnlock(p.Attributes)
	}); err == nil {
		s.locked(func(h held) {
			p, _ := h.settings.Load().Config.Principal(fingerprint)
			h.auditOwnerCall(facts.Observation{Title: "Unlock with an admin's key", Details: map[string]any{"identity": p.Name}}, nil)
		})
	}
	return err
}

// The sealed state keeps each slot's name, since only the admin's unlock key derives it, so revoking the admin deletes the slot. A key's first slot stays until then, so a stolen SSH key cannot swap in its own unlock key.
func (s *state) enrollUnlock(ctx context.Context, fingerprint, name string, wrapper sealedlog.Sealer) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	var err error
	s.locked(func(h held) {
		st := h.settings.Load()
		if st == nil {
			err = errLocked
			return
		}
		p, _ := st.Config.Principal(fingerprint)
		if !mayUnlock(p.Attributes) {
			err = errNotAdmin
			return
		}
		previous := h.doc.UnlockSlots[fingerprint]
		if previous != "" && previous != name {
			err = errUnlockEnrolled
			return
		}
		if err = h.bucket.WriteAll(ctx, name, wrapper.Seal(fingerprint, h.storageKey), nil); err != nil || previous == name {
			return
		}
		next := h.doc
		next.UnlockSlots = maps.Clone(next.UnlockSlots)
		if next.UnlockSlots == nil {
			next.UnlockSlots = map[string]string{}
		}
		next.UnlockSlots[fingerprint] = name
		err = h.commit(ctx, next)
		h.auditOwnerCall(facts.Observation{Title: "Enroll an unlock key", Details: map[string]any{"identity": p.Name}}, err)
	})
	return err
}

func (s held) deleteUnlockSlots(ctx context.Context, names ...string) {
	for _, name := range names {
		if err := s.bucket.Delete(ctx, name); err != nil && gcerrors.Code(err) != gcerrors.NotFound {
			log.Printf("unlock slot: %v", err)
		}
	}
}

// A locked Perimeter knows no identity, so a member's session serves only /unlock until it does.
func (s *state) memberAPI(ctx context.Context, end func(), fingerprint string) http.Handler {
	admin := sync.OnceValue(func() http.Handler { return s.identityAdmin(ctx, end, fingerprint, "", true) })
	unlock := jsonHandler(maxDocumentBytes, func(r *http.Request, in unlockInput) (any, error) {
		if r.Method == http.MethodGet {
			var enrolled bool
			s.locked(func(h held) { _, enrolled = h.doc.UnlockSlots[fingerprint] })
			return enrolled, nil
		}
		return nil, s.unlockAs(r.Context(), fingerprint, in)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case !s.admitsMember(fingerprint):
			end()
			fail(w, errNotMember)
		case r.URL.Path == "/unlock":
			unlock(w, r)
		case s.settings.Load() == nil:
			fail(w, errLocked)
		default:
			admin().ServeHTTP(w, r)
		}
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
