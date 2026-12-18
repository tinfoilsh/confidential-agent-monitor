package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/SherClockHolmes/webpush-go"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/config"
	"github.com/tinfoilsh/confidential-agent-monitor/cmd/perimeter/format"
)

const (
	maxPushSubscriptions = 16
	pushTimeout          = 30 * time.Second
	// Push services may contact the sender through this VAPID subject.
	pushSubject = "https://tinfoil.sh"
	pushTitle   = "Approval needed"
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

// The message is encrypted for the browser, so the push service learns only that a request is waiting.
func (s held) push(f config.Facts) {
	keys, client := s.doc.Keys, s.settings.Load().guardedClient()
	for _, sub := range s.doc.Push {
		message, _ := json.Marshal(pushMessage{Title: pushTitle, Body: f.Principal.Name + " · " + f.Connection, URL: sub.URL})
		go func() {
			ctx, cancel := context.WithTimeout(s.life, pushTimeout)
			defer cancel()
			res, err := webpush.SendNotificationWithContext(ctx, message, &webpush.Subscription{Endpoint: sub.Endpoint, Keys: webpush.Keys{P256dh: sub.Keys.P256dh, Auth: sub.Keys.Auth}},
				&webpush.Options{HTTPClient: client, Subscriber: pushSubject, VAPIDPublicKey: keys.PushPublicKey, VAPIDPrivateKey: keys.PushPrivateKey,
					TTL: int(approvalWait.Seconds()), Urgency: webpush.UrgencyHigh})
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
