package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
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
	"github.com/tinfoilsh/confidential-agent-monitor/connector/worker"
	"github.com/tinfoilsh/confidential-agent-monitor/core"
	"github.com/tinfoilsh/confidential-agent-monitor/core/admission"
	"github.com/tinfoilsh/confidential-agent-monitor/core/approval"
	"github.com/tinfoilsh/confidential-agent-monitor/core/certificates"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/identity"
	"github.com/tinfoilsh/confidential-agent-monitor/core/sealedlog"
	"gocloud.dev/blob"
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
)

var signInLimits = credential.SignInLimits{Timeout: 30 * time.Second, Lifetime: 10 * time.Minute, MaxDeviceExpiry: 24 * time.Hour, MaxDeviceInterval: 3600,
	MaxResponseBytes: 1 << 20, MaxClientIDBytes: 512}

var auditLimits = sealedlog.Limits{FlushInterval: time.Minute, WriteTimeout: 30 * time.Second, SegmentBytes: 8 << 20, MaxBacklog: 64 << 20, PageRecords: 200}

var errOwner error = httpError{errors.New("invalid owner secret"), http.StatusUnauthorized}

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

// A nil slot is the owner's key; an admin's slot unlocks only a state that still records it.
func (s *state) unlock(ctx context.Context, key []byte, minimum uint64, slot *unlockSlot) (bool, error) {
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
	if slot != nil && !slot.admitted(doc, cfg) {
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
	go s.watchConnections()
	return initialized, nil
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
