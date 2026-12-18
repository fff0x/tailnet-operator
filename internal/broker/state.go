package broker

import (
	"encoding/json"
	"time"
)

// Annotation on the hub's Tailnet holds the State.
const Annotation = "tsunaro.io/spoke-keys"

// KeyState is what the hub holds about one spoke's key: the key its admins approved, the key the
// spoke last asked with while it was not approved, that key again once a first of two admins
// approved it, and the time of the newest request the hub answered with a token.
type KeyState struct {
	Approved    string     `json:"approved,omitempty"`
	Requested   string     `json:"requested,omitempty"`
	RequestedAt *time.Time `json:"requestedAt,omitempty"`
	First       string     `json:"first,omitempty"`
	Last        *time.Time `json:"last,omitempty"`
}

// State maps a spoke's name to its KeyState.
type State map[string]KeyState

// ParseState reads the annotation. A text that does not parse is an empty State: nothing is
// approved.
func ParseState(annotation string) State {
	s := State{}
	if annotation != "" && json.Unmarshal([]byte(annotation), &s) != nil {
		return State{}
	}
	return s
}

// Encode is the annotation text; "" for a State that holds nothing.
func (s State) Encode() string {
	for name, k := range s {
		if k == (KeyState{}) {
			delete(s, name)
		}
	}
	if len(s) == 0 {
		return ""
	}
	b, _ := json.Marshal(s)
	return string(b)
}

// Request records that the spoke asked with key. It reports false when the State already says
// so, so that a spoke that asks every minute causes one write.
func (s State) Request(spoke, key string, now time.Time) bool {
	k := s[spoke]
	if key == "" || k.Approved == key || k.Requested == key {
		return false
	}
	at := now.UTC().Truncate(time.Second)
	k.Requested, k.RequestedAt, k.First = key, &at, ""
	s[spoke] = k
	return true
}

// Seen records that a request of time at is answered with a token. It reports false when at is
// not newer than the newest request already answered, so a request that is caught cannot be sent
// again within its skew. The time counts as it was sent, so a newer request of the same second
// is a newer request.
func (s State) Seen(spoke string, at time.Time) bool {
	k := s[spoke]
	seen := at.UTC()
	if k.Last != nil && !seen.After(*k.Last) {
		return false
	}
	k.Last = &seen
	s[spoke] = k
	return true
}

// Approve approves the key the spoke asked with: final makes it the approved key, otherwise it
// is marked as approved by a first admin. With afterFirst a final approval needs that mark. It
// reports false when key is not the requested one or the mark is missing.
func (s State) Approve(spoke, key string, final, afterFirst bool) bool {
	k := s[spoke]
	if key == "" || k.Requested != key || final && afterFirst && k.First != key {
		return false
	}
	if final {
		// The newest answered request stays: an older one must not be sent again.
		k = KeyState{Approved: key, Last: k.Last}
	} else {
		k.First = key
	}
	s[spoke] = k
	return true
}

// Withdraw takes the approval back, a first approval of a request too. It reports whether
// there was one.
func (s State) Withdraw(spoke string) bool {
	k := s[spoke]
	if k.Approved == "" && k.First == "" {
		return false
	}
	k.Approved, k.First = "", ""
	s[spoke] = k
	return true
}
