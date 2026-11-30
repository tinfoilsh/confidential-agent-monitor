package identity

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"

	"github.com/tinfoilsh/confidential-agent-monitor/core/facts"
)

var (
	errNameTaken = errors.New("identity name belongs to an exclusive registration")
	errKeyTaken  = errors.New("key is registered as another identity")
)

type Registry struct {
	mu   sync.Mutex
	keys map[string]*registration
}

type registration struct {
	facts.Principal
	exclusive bool
	lease     uint64
	ctx       context.Context
	end       context.CancelFunc
}

func (r *Registry) Register(fingerprint string, p facts.Principal, exclusive bool) (end func(), err error) {
	p.Key = fingerprint
	r.mu.Lock()
	defer r.mu.Unlock()
	maps.DeleteFunc(r.keys, func(key string, reg *registration) bool {
		taken := exclusive && !reg.exclusive && reg.Name == p.Name && key != fingerprint
		if taken {
			reg.end()
		}
		return taken
	})
	old := r.keys[fingerprint]
	if !exclusive {
		if old != nil && old.exclusive {
			return func() {}, nil
		}
		if old != nil && old.Name != p.Name {
			return nil, errKeyTaken
		}
		for _, reg := range r.keys {
			if reg.exclusive && reg.Name == p.Name {
				return nil, errNameTaken
			}
		}
	}
	reg := old
	if old == nil || old.Name != p.Name {
		if old != nil {
			old.end()
		}
		if r.keys == nil {
			r.keys = map[string]*registration{}
		}
		ctx, end := context.WithCancel(context.Background())
		reg = &registration{ctx: ctx, end: end}
		r.keys[fingerprint] = reg
	}
	reg.Principal, reg.exclusive = p, exclusive
	reg.lease++
	lease := reg.lease
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.keys[fingerprint] == reg && reg.lease == lease {
			reg.end()
			delete(r.keys, fingerprint)
		}
	}, nil
}

func (r *Registry) Unregister(fingerprint string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if reg := r.keys[fingerprint]; reg != nil {
		reg.end()
		delete(r.keys, fingerprint)
	}
}

func (r *Registry) UnregisterShared() {
	r.mu.Lock()
	defer r.mu.Unlock()
	maps.DeleteFunc(r.keys, func(_ string, reg *registration) bool {
		if !reg.exclusive {
			reg.end()
		}
		return !reg.exclusive
	})
}

func (r *Registry) Lookup(fingerprint string) (facts.Principal, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if reg := r.keys[fingerprint]; reg != nil {
		return reg.Principal, true
	}
	return facts.Principal{}, false
}

func (r *Registry) Fingerprints(name string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var fingerprints []string
	for fingerprint, reg := range r.keys {
		if reg.Name == name {
			fingerprints = append(fingerprints, fingerprint)
		}
	}
	slices.Sort(fingerprints)
	return fingerprints
}

func (r *Registry) Hold(ctx context.Context, fingerprint string) (context.Context, context.CancelFunc, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	reg := r.keys[fingerprint]
	if reg == nil {
		return nil, nil, false
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(reg.ctx, cancel)
	return ctx, func() { stop(); cancel() }, true
}
