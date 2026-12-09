package admission

import (
	"context"
	"maps"
	"slices"
	"sync"
)

type Set[T any] struct {
	// L is held by the caller of Hold and Recheck.
	L    sync.Locker
	live map[*member[T]]struct{}
}

type member[T any] struct {
	item T
	end  func()
}

func (s *Set[T]) Hold(ctx context.Context, item T, end func()) {
	if s.live == nil {
		s.live = map[*member[T]]struct{}{}
	}
	m := &member[T]{item, end}
	s.live[m] = struct{}{}
	context.AfterFunc(ctx, func() {
		s.L.Lock()
		defer s.L.Unlock()
		delete(s.live, m)
	})
}

// keep may release L, so the members are collected first and each is checked only while it still holds.
func (s *Set[T]) Recheck(keep func(T) bool) {
	for _, m := range slices.Collect(maps.Keys(s.live)) {
		if _, held := s.live[m]; held && !keep(m.item) {
			m.end()
		}
	}
}
