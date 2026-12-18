package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SherClockHolmes/webpush-go"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/format"
	"github.com/tinfoilsh/confidential-agent-monitor/connector/credential"
	"github.com/tinfoilsh/confidential-agent-monitor/core"
)

const (
	maxPushSubscriptions = 16
	pushTimeout          = 30 * time.Second
	// Push services may contact the sender through this VAPID subject.
	pushSubject = "https://tinfoil.sh"
	pushTitle   = "Approval needed"
	brokenTitle = "Connection needs attention"
	// A connection must stay broken this long before the owner hears of it, so a brief outage stays quiet.
	brokenSettle    = time.Minute
	brokenCheck     = 15 * time.Second
	brokenPushTTL   = 24 * time.Hour
	maxReasonLength = 80
)

type pushMessage struct {
	Title string `json:"title"`
	Body  string `json:"body"`
	URL   string `json:"url"`
}

func (s held) subscribe(r *http.Request, sub format.PushSubscription) (any, error) {
	if u, err := url.Parse(sub.Endpoint); err != nil || u.Scheme != "https" || sub.Keys.P256dh == "" || sub.Keys.Auth == "" {
		return nil, errors.New("a push subscription needs an HTTPS endpoint and its keys")
	}
	next := s.doc
	next.Push = append(withoutEndpoint(next.Push, sub.Endpoint), sub)
	next.Push = next.Push[max(0, len(next.Push)-maxPushSubscriptions):]
	return nil, s.commit(r.Context(), next)
}

func (s held) unsubscribe(ctx context.Context, endpoint string) error {
	next := s.doc
	next.Push = withoutEndpoint(next.Push, endpoint)
	return s.commit(ctx, next)
}

func withoutEndpoint(subs []format.PushSubscription, endpoint string) []format.PushSubscription {
	return slices.DeleteFunc(slices.Clone(subs), func(sub format.PushSubscription) bool { return sub.Endpoint == endpoint })
}

func (s held) push(f summaryFacts) {
	s.notify(pushMessage{Title: pushTitle, Body: f.Principal.Name + " · " + f.Connection}, "", approvalWait, webpush.UrgencyHigh)
}

// The message is encrypted for the browser, so the push service learns only that something needs the owner.
// A page replaces the fragment of the console URL each subscription gave.
func (s held) notify(m pushMessage, page string, ttl time.Duration, urgency webpush.Urgency) {
	keys, client := s.doc.Keys, s.settings.Load().guardedClient()
	for _, sub := range s.doc.Push {
		m.URL = sub.URL
		if u, err := url.Parse(sub.URL); err == nil && page != "" {
			u.Fragment = page
			m.URL = u.String()
		}
		message, _ := json.Marshal(m)
		go func() {
			ctx, cancel := context.WithTimeout(s.life, pushTimeout)
			defer cancel()
			res, err := webpush.SendNotificationWithContext(ctx, message, &webpush.Subscription{Endpoint: sub.Endpoint, Keys: webpush.Keys{P256dh: sub.Keys.P256dh, Auth: sub.Keys.Auth}},
				&webpush.Options{HTTPClient: client, Subscriber: pushSubject, VAPIDPublicKey: keys.PushPublicKey, VAPIDPrivateKey: keys.PushPrivateKey,
					TTL: int(ttl.Seconds()), Urgency: urgency})
			if err != nil {
				log.Printf("push: %v", err)
				return
			}
			res.Body.Close()
			// The browser dropped the subscription.
			if res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusGone {
				s.locked(func(h held) { err = h.unsubscribe(s.life, sub.Endpoint) })
			} else if res.StatusCode >= http.StatusMultipleChoices {
				err = errors.New(res.Status)
			}
			if err != nil {
				log.Printf("push: %v", err)
			}
		}()
	}
}

// Only a connection seen working has an outage; a zero since means it has not broken since it last worked.
type outage struct {
	since    time.Time
	notified bool
}

type outages map[string]*outage

// observe reports whether a connection that worked has now stayed broken for brokenSettle, once until it works again.
func (o outages) observe(now time.Time, name string, working, broken bool) bool {
	w := o[name]
	switch {
	case working:
		o[name] = &outage{}
	case !broken || w == nil:
	case w.since.IsZero():
		w.since = now
	case !w.notified && now.Sub(w.since) >= brokenSettle:
		w.notified = true
		return true
	}
	return false
}

// Neither a connector's readiness nor a token's expiry raises an event, so one loop reads every connection's state on a ticker.
func (s *state) watchConnections() {
	seen := outages{}
	tick := time.NewTicker(brokenCheck)
	defer tick.Stop()
	for {
		select {
		case <-s.life.Done():
			return
		case now := <-tick.C:
			s.locked(func(h held) { h.checkConnections(seen, now) })
		}
	}
}

func (s held) checkConnections(seen outages, now time.Time) {
	st, status := s.settings.Load(), s.table.Connections()
	for name := range seen {
		if st.connections[name] == nil {
			delete(seen, name)
		}
	}
	for name, c := range st.connections {
		problem := s.connectionProblem(name, c, status[name])
		if seen.observe(now, name, problem == "" && status[name].State == core.StateReady, problem != "") {
			s.notify(pushMessage{Title: brokenTitle, Body: problem}, "connection/"+name, brokenPushTTL, webpush.UrgencyNormal)
		}
	}
}

// A problem is what the console shows: a credential that needs signing in again, else a connection in error.
func (s held) connectionProblem(name string, c *installed, status core.Status) string {
	for secret := range c.placeholders {
		if kind, _ := credential.Describe(s.doc.Credentials.Get(format.SecretID{Connection: name, Name: secret})); kind == "oauth-required" {
			return name + " needs signing in again"
		}
	}
	if status.State != core.StateError {
		return ""
	}
	reason := status.Error
	if i := strings.LastIndex(reason, ": "); i >= 0 && i+2 < len(reason) {
		reason = reason[i+2:]
	}
	if utf8.RuneCountInString(reason) > maxReasonLength {
		reason = string([]rune(reason)[:maxReasonLength]) + "…"
	}
	return name + " stopped working: " + reason
}
