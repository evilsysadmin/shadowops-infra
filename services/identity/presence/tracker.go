// Package presence implements the bounded process-local staging presence
// contract. It has no network entrypoint and does not authenticate callers.
// Ingress must check the exact live account/session and game before Touch.
package presence

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"regexp"
	"sync"
	"time"
)

const TTL = 90 * time.Second
const MaxEntries = 1024

var (
	ErrInvalid     = errors.New("invalid presence observation")
	ErrFull        = errors.New("presence capacity reached")
	subjectPattern = regexp.MustCompile("^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$")
)

// Only reviewed finite phases, not arbitrary routes or mission identifiers.
var phases = map[string][]string{
	"pawn-action": {"lobby", "playing", "results"},
	"tactical":    {"hideout", "briefing", "mission", "debrief"},
}

type key struct {
	subject [32]byte
	game    string
}
type record struct {
	phase   string
	expires time.Time
}

// Snapshot contains only bounded aggregate gauges, not a public API.
type Snapshot struct {
	ActiveUsers int                     `json:"activeUsers"`
	Games       map[string]GameSnapshot `json:"games"`
}
type GameSnapshot struct {
	ActiveUsers int            `json:"activeUsers"`
	Phases      map[string]int `json:"phases"`
	Observed    bool           `json:"observed"`
}
type Tracker struct {
	mu       sync.Mutex
	salt     [32]byte
	entries  map[key]record
	observed map[string]bool
	now      func() time.Time
	max      int
}

// New uses a per-process ephemeral HMAC key; raw subjects and stable
// identifiers are never persisted, logged or included in snapshots.
func New() (*Tracker, error) {
	var salt [32]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, err
	}
	return newTracker(salt, time.Now, MaxEntries), nil
}
func newTracker(salt [32]byte, now func() time.Time, max int) *Tracker {
	return &Tracker{salt: salt, entries: make(map[key]record), observed: make(map[string]bool), now: now, max: max}
}
func validPhase(game, phase string) bool {
	for _, allowed := range phases[game] {
		if phase == allowed {
			return true
		}
	}
	return false
}
func (t *Tracker) subjectKey(subject string) [32]byte {
	mac := hmac.New(sha256.New, t.salt[:])
	mac.Write([]byte("shadowops:staging:presence:v1:"))
	mac.Write([]byte(subject))
	var result [32]byte
	copy(result[:], mac.Sum(nil))
	return result
}
func (t *Tracker) expire(now time.Time) {
	for k, value := range t.entries {
		if !now.Before(value.expires) {
			delete(t.entries, k)
		}
	}
}

// Touch refreshes one authenticated subject/game pair for 90s using server
// time. Multiple tabs count once per game; the latest admitted phase wins.
// Distinct games are counted separately but the user only once globally.
func (t *Tracker) Touch(subject, game, phase string) error {
	if t == nil || !subjectPattern.MatchString(subject) || !validPhase(game, phase) {
		return ErrInvalid
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.expire(now)
	k := key{subject: t.subjectKey(subject), game: game}
	if _, exists := t.entries[k]; !exists && len(t.entries) >= t.max {
		return ErrFull
	}
	t.entries[k] = record{phase: phase, expires: now.Add(TTL)}
	t.observed[game] = true
	return nil
}

// Snapshot returns a copy. Expired records disappear on heartbeat or scrape;
// private scrapes must continue even when no players are present.
func (t *Tracker) Snapshot() Snapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.expire(t.now())
	return t.snapshotLocked()
}

// AccountPhases joins only subjects already authorized by the admin inventory.
// The result is aligned with the supplied page, never a global identity list.
type AccountPhases map[string]string

// AdminSnapshot returns a consistent aggregate and a bounded per-page join.
// The caller must enforce live platform-admin authorization first.
func (t *Tracker) AdminSnapshot(subjects []string) (Snapshot, []AccountPhases) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.expire(t.now())
	result := t.snapshotLocked()
	if len(subjects) > 50 {
		return result, nil
	}
	rows := make([]AccountPhases, len(subjects))
	for n, subject := range subjects {
		rows[n] = AccountPhases{}
		if !subjectPattern.MatchString(subject) {
			continue
		}
		id := t.subjectKey(subject)
		for game := range phases {
			if rec, ok := t.entries[key{subject: id, game: game}]; ok {
				rows[n][game] = rec.phase
			}
		}
	}
	return result, rows
}

func (t *Tracker) snapshotLocked() Snapshot {
	result := Snapshot{Games: map[string]GameSnapshot{}}
	for game, allowed := range phases {
		g := GameSnapshot{Phases: map[string]int{}, Observed: t.observed[game]}
		for _, phase := range allowed {
			g.Phases[phase] = 0
		}
		result.Games[game] = g
	}
	users := map[[32]byte]bool{}
	for k, rec := range t.entries {
		users[k.subject] = true
		g := result.Games[k.game]
		g.ActiveUsers++
		g.Phases[rec.phase]++
		result.Games[k.game] = g
	}
	result.ActiveUsers = len(users)
	return result
}
