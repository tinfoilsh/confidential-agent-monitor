// Package owner calls a Perimeter's owner API: over HTTP with an owner key or a local panel's session, or over the
// owner channel of an SSH connection whose host key the caller has already verified.
package owner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Caller makes one owner API call. A nil out discards the answer.
type Caller interface {
	Call(ctx context.Context, method, path string, input, out any) error
}

// StatusError is an answer other than 200.
type StatusError struct {
	Status int
	Body   []byte
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("owner API returned HTTP %d: %s", e.Status, bytes.TrimSpace(e.Body))
}

// API is the owner API's calls that clients share.
type API struct{ Caller }

// View is the Perimeter's state as its owner API reports it.
type View struct {
	Generation uint64 `json:"generation"`
	Revision   uint64 `json:"revision"`
	HostKey    string `json:"host_key"`
	CA         string `json:"ca"`
	Config     Config `json:"config"`
}

type Config struct {
	Identities  map[string]Identity                   `json:"identities"`
	Connections map[string]map[string]json.RawMessage `json:"connections"`
}

type Identity struct {
	Key string `json:"key"`
}

// IdentityOf names the identity that holds key, an authorized_keys line, or nothing when none does.
func (v View) IdentityOf(key string) string {
	want, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key))
	if err != nil {
		return ""
	}
	for name, identity := range v.Config.Identities {
		held, _, _, _, err := ssh.ParseAuthorizedKey([]byte(identity.Key))
		if err == nil && bytes.Equal(held.Marshal(), want.Marshal()) {
			return name
		}
	}
	return ""
}

// Change sets or deletes one path of the policy.
type Change struct {
	Path   []string `json:"path"`
	Value  any      `json:"value,omitempty"`
	Delete bool     `json:"delete,omitempty"`
}

func (a API) View(ctx context.Context) (view View, err error) {
	return view, a.Call(ctx, http.MethodGet, "/", nil, &view)
}

// Unlock opens a Perimeter that holds its own storage key, refusing a state older than generation.
func (a API) Unlock(ctx context.Context, generation uint64) (view View, err error) {
	return view, a.Call(ctx, http.MethodPost, "/unlock", map[string]uint64{"generation": generation}, &view)
}

func (a API) Edit(ctx context.Context, changes ...Change) (view View, err error) {
	return view, a.Call(ctx, http.MethodPost, "/policy/edits", map[string]any{"changes": changes}, &view)
}

// Policy is the policy's TOML source, and its expansion when asked for.
type Policy struct {
	Source    string `json:"source"`
	Revision  uint64 `json:"revision"`
	Effective string `json:"effective"`
	// Raw is the answer as the Perimeter sent it.
	Raw json.RawMessage `json:"-"`
}

func (a API) Policy(ctx context.Context, effective bool) (policy Policy, err error) {
	path := "/policy"
	if effective {
		path += "?effective"
	}
	if err = a.Call(ctx, http.MethodGet, path, nil, &policy.Raw); err == nil {
		err = json.Unmarshal(policy.Raw, &policy)
	}
	return policy, err
}

// Preview is what replacing the policy would change.
type Preview struct {
	SourceDiff    string `json:"source_diff"`
	EffectiveDiff string `json:"effective_diff"`
}

func (a API) Preview(ctx context.Context, source string) (preview Preview, err error) {
	return preview, a.Call(ctx, http.MethodPost, "/policy/preview", map[string]string{"source": source}, &preview)
}

func (a API) Apply(ctx context.Context, source string) error {
	return a.Call(ctx, http.MethodPost, "/policy", map[string]string{"source": source}, nil)
}

// Record is a request the Perimeter decided or holds for an answer.
type Record struct {
	ID       string    `json:"id"`
	State    string    `json:"state"`
	Time     time.Time `json:"time"`
	Facts    Facts     `json:"facts"`
	Decision *Decision `json:"decision,omitempty"`
	// Raw is the record as the Perimeter sent it.
	Raw json.RawMessage `json:"-"`
}

type Facts struct {
	Principal  Principal  `json:"principal"`
	Connection string     `json:"connection"`
	Operation  *Operation `json:"operation"`
	Title      string     `json:"title"`
}

type Principal struct {
	Name string `json:"name"`
}

type Operation struct {
	ID string `json:"id"`
}

type Decision struct {
	Gaps []Gap `json:"gaps"`
}

// Gap is one thing an approval has to waive.
type Gap struct {
	ID      string `json:"id"`
	Message string `json:"message"`
}

const StatePending = "pending"

// The answers to a waiting request.
const (
	Once = "once"
	Save = "save"
	Deny = "deny"
)

func (r *Record) UnmarshalJSON(data []byte) error {
	type plain Record
	if err := json.Unmarshal(data, (*plain)(r)); err != nil {
		return err
	}
	r.Raw = bytes.Clone(data)
	return nil
}

// Requests lists the live requests, newest first.
func (a API) Requests(ctx context.Context) (records []Record, err error) {
	return records, a.Call(ctx, http.MethodGet, "/requests", nil, &records)
}

func (a API) Request(ctx context.Context, id string) (record Record, err error) {
	return record, a.Call(ctx, http.MethodGet, "/requests/"+url.PathEscape(id), nil, &record)
}

// Answer decides a waiting request as the console's buttons do. An approval waives the gaps the request shows now, and
// minutes limits how long a saved rule lasts.
func (a API) Answer(ctx context.Context, id, choice string, minutes int) error {
	gaps := []string{}
	if choice != Deny {
		record, err := a.Request(ctx, id)
		if err != nil {
			return err
		}
		if record.Decision != nil {
			for _, gap := range record.Decision.Gaps {
				gaps = append(gaps, gap.ID)
			}
		}
	}
	policy, err := a.Policy(ctx, false)
	if err != nil {
		return err
	}
	return a.Call(ctx, http.MethodPost, "/requests/"+url.PathEscape(id),
		map[string]any{"decision": choice, "gaps": gaps, "minutes": minutes, "revision": policy.Revision}, nil)
}

// An identity named after a computer is this much of its hostname and this many digits of its key's hash.
const (
	identityLabelLength = 40
	identityKeyDigits   = 8
	fallbackLabel       = "local"
)

// IdentityName names a computer's identity after its hostname and its key, an authorized_keys line.
func IdentityName(hostname, key string) string {
	label := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '-'
	}, strings.ToLower(strings.SplitN(hostname, ".", 2)[0]))
	for strings.Contains(label, "--") {
		label = strings.ReplaceAll(label, "--", "-")
	}
	if len(label) > identityLabelLength {
		label = label[:identityLabelLength]
	}
	if label = strings.Trim(label, "-"); label == "" {
		label = fallbackLabel
	}
	fields := strings.Fields(key)
	if parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key)); err == nil {
		fields = strings.Fields(string(ssh.MarshalAuthorizedKey(parsed)))
	}
	sum := sha256.Sum256([]byte(strings.Join(fields[:min(len(fields), 2)], " ")))
	return label + "-" + hex.EncodeToString(sum[:])[:identityKeyDigits]
}
