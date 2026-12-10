package main

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"maps"
	"net/http"
	"sync"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/config"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/format"
	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
	"github.com/tinfoilsh/confidential-agent-monitor/core/sealedlog"
	"gocloud.dev/blob"
	"gocloud.dev/gcerrors"
)

const (
	unlockAttribute    = "unlock"
	unlockSlotPrefix   = "unlock/"
	unlockSlotNameInfo = "tinfoil perimeter unlock slot name v1"
	unlockSlotKeyInfo  = "tinfoil perimeter unlock slot key v1"
	// Unlocks with an admin's key, from every session together, refill at this interval up to a burst.
	unlockAttemptInterval = time.Second
	unlockAttemptBurst    = 10
)

var (
	errNotAdmin       = httpError{errors.New("the Perimeter's owner has not made this key an admin"), http.StatusForbidden}
	errTooManyUnlocks = httpError{errors.New("too many unlock attempts; try again shortly"), http.StatusTooManyRequests}
	errUnlockEnrolled = httpError{errors.New("this key already has an unlock key; the owner must make it an admin again to replace it"), http.StatusConflict}
	errUnlockOwner    = httpError{errors.New("only the Perimeter's owner changes which keys may unlock it"), http.StatusForbidden}
)

func mayUnlock(attributes map[string]json.RawMessage) bool {
	var admin bool
	return json.Unmarshal(attributes[unlockAttribute], &admin) == nil && admin
}

func isAdmin(cfg *config.Config, fingerprint string) bool {
	p, _ := cfg.Principal(fingerprint)
	return mayUnlock(p.Attributes)
}

func adminKeys(cfg *config.Config) map[string]bool {
	keys := map[string]bool{}
	for _, id := range cfg.Identities {
		if mayUnlock(id.Attributes) {
			keys[id.Key] = true
		}
	}
	return keys
}

// The slot's name and key both derive from the admin's unlock key, so the bucket learns neither who holds a slot nor what opens it.
type unlockSlot struct {
	fingerprint, name string
	sealer            sealedlog.Sealer
}

func newUnlockSlot(fingerprint string, unlockKey []byte) (*unlockSlot, error) {
	name, err := hkdf.Key(sha256.New, unlockKey, nil, unlockSlotNameInfo, sha256.Size)
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Key(sha256.New, unlockKey, nil, unlockSlotKeyInfo, sealedlog.KeyBytes)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	sealer, err := sealedlog.NewSealer(key)
	return &unlockSlot{fingerprint, unlockSlotPrefix + hex.EncodeToString(name), sealer}, err
}

func (u *unlockSlot) read(ctx context.Context, bucket *blob.Bucket) ([]byte, error) {
	sealed, err := bucket.ReadAll(ctx, u.name)
	if err != nil {
		if gcerrors.Code(err) != gcerrors.NotFound {
			log.Printf("unlock slot: %v", err)
		}
		return nil, errOwner
	}
	stateKey, err := u.sealer.Open(u.fingerprint, sealed)
	if err != nil {
		return nil, errOwner
	}
	return stateKey, nil
}

func (u *unlockSlot) write(ctx context.Context, bucket *blob.Bucket, stateKey []byte) error {
	return bucket.WriteAll(ctx, u.name, u.sealer.Seal(u.fingerprint, stateKey), nil)
}

func (u *unlockSlot) admitted(doc format.Document, cfg *config.Config) bool {
	return doc.UnlockSlots[u.fingerprint] == u.name && isAdmin(cfg, u.fingerprint)
}

// Anyone may try an unlock key: while locked it unlocks through the key's slot, and once unlocked it enrolls that slot if the key is an admin's.
func (s *state) unlockAs(ctx context.Context, fingerprint string, in unlockInput) error {
	defer clear(in.StorageKey)
	if len(in.StorageKey) != sealedlog.KeyBytes {
		return errOwner
	}
	slot, err := newUnlockSlot(fingerprint, in.StorageKey)
	if err != nil {
		return err
	}
	if _, unlocked := s.generation(); unlocked {
		return s.enrollUnlock(ctx, slot)
	}
	if !s.unlocks.Allow() {
		return errTooManyUnlocks
	}
	stateKey, err := slot.read(ctx, s.bucket)
	if err != nil {
		return err
	}
	defer clear(stateKey)
	if _, err := s.unlock(ctx, stateKey, in.Generation, slot); err != nil {
		return err
	}
	s.locked(func(h held) {
		p, _ := h.settings.Load().Config.Principal(fingerprint)
		h.auditOwnerCall(facts.Observation{Title: "Unlock with an admin's key", Details: map[string]any{"identity": p.Name}}, nil)
	})
	return nil
}

// A key's first slot stays until the owner revokes the admin, so a stolen SSH key cannot swap in its own unlock key.
func (s *state) enrollUnlock(ctx context.Context, slot *unlockSlot) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	var err error
	s.locked(func(h held) {
		st := h.settings.Load()
		if st == nil {
			err = errLocked
			return
		}
		p, _ := st.Config.Principal(slot.fingerprint)
		previous := h.doc.UnlockSlots[slot.fingerprint]
		if !mayUnlock(p.Attributes) || previous == slot.name {
			return
		}
		if previous != "" {
			err = errUnlockEnrolled
			return
		}
		if err = slot.write(ctx, h.bucket, h.storageKey); err != nil {
			return
		}
		next := h.doc
		next.UnlockSlots = maps.Clone(next.UnlockSlots)
		if next.UnlockSlots == nil {
			next.UnlockSlots = map[string]string{}
		}
		next.UnlockSlots[slot.fingerprint] = slot.name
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
	// An unlock answers with the overview this key may read, as the owner's does.
	unlock := func(w http.ResponseWriter, r *http.Request) {
		var in unlockInput
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxDocumentBytes))
		if err == nil {
			err = json.Unmarshal(raw, &in)
		}
		if err == nil {
			err = s.unlockAs(r.Context(), fingerprint, in)
		}
		if err != nil {
			fail(w, err)
			return
		}
		read := r.Clone(r.Context())
		read.Method, read.URL.Path, read.URL.RawPath, read.Body = http.MethodGet, "/", "", http.NoBody
		admin().ServeHTTP(w, read)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case !s.admitsMember(fingerprint):
			end()
			fail(w, errNotMember)
		case r.URL.Path == "/unlock" && r.Method == http.MethodPost:
			unlock(w, r)
		case s.settings.Load() == nil:
			fail(w, errLocked)
		default:
			admin().ServeHTTP(w, r)
		}
	})
}
