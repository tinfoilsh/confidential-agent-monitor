package main

import (
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"sync"
	"time"
)

const (
	keySyncRoute    = "/key-sync/{request}"
	maxKeySyncs     = 1024
	maxKeySyncBytes = 8192
	keySyncLifetime = 10 * time.Minute
)

var (
	keySyncRequest = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	keySyncPayload = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

type keySyncs struct {
	mu      sync.Mutex
	pending map[string]keySync
}

type keySync struct {
	payload []byte
	expires time.Time
}

func (k *keySyncs) register(mux *http.ServeMux) {
	mux.HandleFunc("POST "+keySyncRoute, k.deposit)
	mux.HandleFunc("GET "+keySyncRoute, k.collect)
}

func (k *keySyncs) deposit(w http.ResponseWriter, r *http.Request) {
	request := r.PathValue("request")
	payload, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxKeySyncBytes))
	if err != nil || !keySyncRequest.MatchString(request) || !keySyncPayload.Match(payload) {
		http.Error(w, "malformed key sync", http.StatusBadRequest)
		return
	}
	now := time.Now()
	k.mu.Lock()
	defer k.mu.Unlock()
	maps.DeleteFunc(k.pending, func(_ string, s keySync) bool { return now.After(s.expires) })
	if _, taken := k.pending[request]; taken {
		http.Error(w, "this key sync was already sent", http.StatusConflict)
		return
	}
	if len(k.pending) >= maxKeySyncs {
		// Anyone may deposit, so a flood evicts the oldest sync and must outpace the CLI's polling to drop one.
		delete(k.pending, slices.MinFunc(slices.Collect(maps.Keys(k.pending)), func(a, b string) int {
			return k.pending[a].expires.Compare(k.pending[b].expires)
		}))
	}
	k.pending[request] = keySync{payload: payload, expires: now.Add(keySyncLifetime)}
	w.WriteHeader(http.StatusNoContent)
}

func (k *keySyncs) collect(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	s, ok := k.pending[r.PathValue("request")]
	delete(k.pending, r.PathValue("request"))
	k.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	if !ok || time.Now().After(s.expires) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Write(s.payload)
}
