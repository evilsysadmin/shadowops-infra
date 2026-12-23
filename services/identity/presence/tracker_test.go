package presence

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

const userA = "12345678-1234-4234-8234-123456789abc"
const userB = "12345678-1234-4234-9234-123456789abc"

func fixture(max int) (*Tracker, *time.Time) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	return newTracker([32]byte{1}, func() time.Time { return now }, max), &now
}
func TestDedupAcrossTabsAndGames(t *testing.T) {
	tr, _ := fixture(8)
	for _, x := range [][3]string{{userA, "pawn-action", "lobby"}, {userA, "pawn-action", "playing"}, {userA, "pawn-action", "playing"}, {userA, "tactical", "hideout"}, {userB, "tactical", "mission"}} {
		if err := tr.Touch(x[0], x[1], x[2]); err != nil {
			t.Fatal(err)
		}
	}
	s := tr.Snapshot()
	if s.ActiveUsers != 2 || s.Games["pawn-action"].ActiveUsers != 1 || s.Games["tactical"].ActiveUsers != 2 || s.Games["pawn-action"].Phases["playing"] != 1 || s.Games["pawn-action"].Phases["lobby"] != 0 {
		t.Fatalf("unexpected aggregate %+v", s)
	}
}
func TestExpiryAndRefresh(t *testing.T) {
	tr, now := fixture(8)
	if err := tr.Touch(userA, "pawn-action", "playing"); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(89 * time.Second)
	if tr.Snapshot().ActiveUsers != 1 {
		t.Fatal("expired too early")
	}
	if err := tr.Touch(userA, "pawn-action", "results"); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(89 * time.Second)
	if tr.Snapshot().Games["pawn-action"].Phases["results"] != 1 {
		t.Fatal("refresh lost")
	}
	*now = now.Add(time.Second)
	if tr.Snapshot().ActiveUsers != 0 || len(tr.entries) != 0 {
		t.Fatal("expired observation retained")
	}
}
func TestCapacity(t *testing.T) {
	tr, now := fixture(1)
	if err := tr.Touch(userA, "pawn-action", "playing"); err != nil {
		t.Fatal(err)
	}
	if err := tr.Touch(userB, "pawn-action", "playing"); !errors.Is(err, ErrFull) {
		t.Fatalf("capacity: %v", err)
	}
	if err := tr.Touch(userA, "pawn-action", "results"); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(TTL)
	if err := tr.Touch(userB, "pawn-action", "playing"); err != nil {
		t.Fatal(err)
	}
	if tr.Snapshot().ActiveUsers != 1 {
		t.Fatal("invalid capacity after expiry")
	}
}
func TestRejectsUnboundedFields(t *testing.T) {
	tr, _ := fixture(8)
	for _, x := range [][3]string{{"alice", "pawn-action", "playing"}, {userA, "unknown", "playing"}, {userA, "pawn-action", "/level/123"}, {userA, "pawn-action", "mission"}, {userA, "tactical", "name@example.com"}} {
		if err := tr.Touch(x[0], x[1], x[2]); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted invalid field: %v", err)
		}
	}
	if tr.Snapshot().ActiveUsers != 0 {
		t.Fatal("invalid event counted")
	}
}
func TestSnapshotNoIdentifiersOrMutableAliases(t *testing.T) {
	tr, _ := fixture(8)
	if err := tr.Touch(userA, "pawn-action", "playing"); err != nil {
		t.Fatal(err)
	}
	s := tr.Snapshot()
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), userA) || strings.Contains(string(data), "subject") {
		t.Fatal("identifier exposed")
	}
	s.Games["pawn-action"].Phases["playing"] = 90
	delete(s.Games, "tactical")
	if tr.Snapshot().Games["pawn-action"].Phases["playing"] != 1 || len(tr.Snapshot().Games) != 2 {
		t.Fatal("snapshot aliased tracker")
	}
}
func TestConcurrentRefreshAndSnapshot(t *testing.T) {
	tr, _ := fixture(8)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := tr.Touch(userA, "pawn-action", "playing"); err != nil {
				t.Error(err)
			}
			_ = tr.Snapshot()
		}()
	}
	wg.Wait()
	if tr.Snapshot().ActiveUsers != 1 {
		t.Fatal("duplicate concurrent users")
	}
}

func TestAdminJoinIsBoundedAndUsesSameExpiry(t *testing.T) {
	tr, now := fixture(8)
	if tr.Snapshot().Games["pawn-action"].Observed {
		t.Fatal("unobserved pilot marked ready")
	}
	if err := tr.Touch(userA, "pawn-action", "playing"); err != nil {
		t.Fatal(err)
	}
	if err := tr.Touch(userB, "tactical", "mission"); err != nil {
		t.Fatal(err)
	}
	aggregate, rows := tr.AdminSnapshot([]string{userA, ""})
	if aggregate.ActiveUsers != 2 || !aggregate.Games["pawn-action"].Observed || len(rows) != 2 || rows[0]["pawn-action"] != "playing" || len(rows[1]) != 0 {
		t.Fatal("incorrect private join", aggregate, rows)
	}
	rows[0]["pawn-action"] = "fake"
	*now = now.Add(TTL)
	aggregate, rows = tr.AdminSnapshot([]string{userA, userB})
	if aggregate.ActiveUsers != 0 || !aggregate.Games["pawn-action"].Observed || len(rows[0]) != 0 || len(rows[1]) != 0 {
		t.Fatal("expired user still visible")
	}
	_, rows = tr.AdminSnapshot(make([]string, 51))
	if rows != nil {
		t.Fatal("unbounded join")
	}
}
