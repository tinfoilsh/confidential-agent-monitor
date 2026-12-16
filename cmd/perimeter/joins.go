package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	invitePrefix = "tinfoil-perimeter-invite-v1\x00"
	maxJoins     = 64
)

var (
	errInvite        = errors.New("this invite link was not signed by the Perimeter's owner")
	errInviteExpired = errors.New("this invite link has expired; ask for a new one")
	errJoinsFull     = errors.New("too many people are waiting to join this Perimeter")
)

// A key asking to join, with the access its invite grants; the owner's console applies the grant on approval.
type joinRequest struct {
	Key         string          `json:"key"`
	Grant       json.RawMessage `json:"grant"`
	fingerprint string
	expires     time.Time
}

type joins struct {
	mu      sync.Mutex
	pending map[string]joinRequest
}

// An invite is a grant naming when it expires, a dot, then the owner's signature over the grant.
func (j *joins) add(owner, key ssh.PublicKey, invite string) error {
	encoded, signed, _ := strings.Cut(invite, ".")
	grant, err := base64.RawURLEncoding.DecodeString(encoded)
	raw, sigErr := base64.RawURLEncoding.DecodeString(signed)
	var signature ssh.Signature
	var terms struct {
		Expires int64 `json:"expires"`
	}
	if err != nil || sigErr != nil || ssh.Unmarshal(raw, &signature) != nil ||
		owner.Verify(append([]byte(invitePrefix), grant...), &signature) != nil || json.Unmarshal(grant, &terms) != nil {
		return errInvite
	}
	expires := time.Unix(terms.Expires, 0)
	if time.Now().After(expires) {
		return errInviteExpired
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	j.mu.Lock()
	defer j.mu.Unlock()
	j.prune(nil)
	if _, known := j.pending[line]; !known && len(j.pending) >= maxJoins {
		return errJoinsFull
	}
	if j.pending == nil {
		j.pending = map[string]joinRequest{}
	}
	j.pending[line] = joinRequest{line, grant, ssh.FingerprintSHA256(key), expires}
	return nil
}

// list leaves out, and forgets, requests whose invite expired or whose key is now an identity.
func (j *joins) list(enrolled map[string]string) []joinRequest {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.prune(enrolled)
	return slices.SortedFunc(maps.Values(j.pending), func(a, b joinRequest) int { return strings.Compare(a.Key, b.Key) })
}

func (j *joins) prune(enrolled map[string]string) {
	now := time.Now()
	maps.DeleteFunc(j.pending, func(_ string, r joinRequest) bool { return now.After(r.expires) || enrolled[r.fingerprint] != "" })
}

func (j *joins) remove(_ *http.Request, key string) (any, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	delete(j.pending, key)
	return nil, nil
}
