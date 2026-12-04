package main

import (
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxJoins        = 64
	maxJoinBytes    = 4 << 10
	joinReadTimeout = 10 * time.Second
)

var (
	errJoinsFull = httpError{errors.New("too many people are waiting to join this Perimeter"), http.StatusTooManyRequests}
	errJoinText  = errors.New("a join request must be UTF-8 text")
)

// Join requests are opaque strings only the owner can open, kept in memory until the owner removes them.
type joins struct {
	mu      sync.Mutex
	pending map[string]bool
}

// Anyone may leave a join request; it is sealed under the invite link's key, so it needs no session.
func (j *joins) add(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(joinReadTimeout))
	sealed, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxJoinBytes))
	if err == nil && !utf8.Valid(sealed) {
		err = errJoinText
	}
	if err != nil {
		fail(w, err)
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.pending[string(sealed)] && len(j.pending) >= maxJoins {
		fail(w, errJoinsFull)
		return
	}
	if j.pending == nil {
		j.pending = map[string]bool{}
	}
	j.pending[string(sealed)] = true
	w.WriteHeader(http.StatusNoContent)
}

func (j *joins) list(*http.Request, struct{}) (any, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	list := slices.AppendSeq([]string{}, maps.Keys(j.pending))
	slices.Sort(list)
	return list, nil
}

func (j *joins) remove(_ *http.Request, sealed string) (any, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	delete(j.pending, sealed)
	return nil, nil
}
