package revocation

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func TestNativeLifecycleRetirementReplica(t *testing.T) {
	client, db := replica(t)
	ctx := context.Background()
	for _, name := range []string{lifecycleJournalCollection, lifecyclePolicyCollection, lifecycleTokenCollection} {
		if err := db.Collection(name).Drop(ctx); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		c, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		for _, name := range []string{lifecycleJournalCollection, lifecyclePolicyCollection, lifecycleTokenCollection} {
			_ = db.Collection(name).Drop(c)
		}
	})
	_, cmd, actor, target, _, op, sec := lifecycleFixture(t, LifecycleRetire, suspendedState)
	now := time.Now().UTC()
	a := cmd.Approval
	a.IssuedAt, a.ExpiresAt = now.Unix(), now.Add(time.Minute).Unix()
	cmd = signLifecycle(t, a, op, sec)
	opKey, secKey := op.Public().(ed25519.PublicKey), sec.Public().(ed25519.PublicKey)
	if _, err := NewStagingNativeLifecycleExecutor(ctx, client, opKey, secKey); !errors.Is(err, ErrApprovalStore) {
		t.Fatal("missing audit index accepted", err)
	}
	journal := db.Collection(lifecycleJournalCollection)
	_, err := journal.Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys: requiredJournalKeys(), Options: options.Index().SetName(lifecycleJournalIndex).SetUnique(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []LifecycleAccount{actor, target} {
		_, err := db.Collection("pending_accounts").InsertOne(ctx, bson.D{
			{Key: "_id", Value: row.Subject}, {Key: "environment", Value: row.Environment},
			{Key: "source", Value: row.Source}, {Key: "role", Value: row.Role}, {Key: "alias_key", Value: row.Name},
			{Key: "state", Value: row.State}, {Key: "credentials_disabled", Value: row.CredentialsDisabled},
			{Key: "credential_version", Value: row.CredentialVersion}, {Key: "session_version", Value: row.SessionVersion},
			{Key: "credential_hash", Value: "synthetic-only"}, {Key: "recovery_digest", Value: strings.Repeat("a", 64)},
			{Key: "created_at", Value: now},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	addSession(t, db, actor.Subject, actor.SessionVersion, 60)
	addSession(t, db, target.Subject, target.SessionVersion, 61)
	tokens := db.Collection(lifecycleTokenCollection)
	if _, err := tokens.InsertOne(ctx, bson.D{
		{Key: "_id", Value: "fixture-token"}, {Key: "issuer", Value: lifecycleIssuer},
		{Key: "subject", Value: target.Subject}, {Key: "active", Value: true},
	}); err != nil {
		t.Fatal(err)
	}
	r, err := NewStagingNativeLifecycleExecutor(ctx, client, opKey, secKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.ApplyApprovedNativeLifecycle(ctx, cmd); !errors.Is(err, ErrApprovalDenied) {
		t.Fatal("absent signer policy accepted", err)
	}
	opHash, secHash := sha256.Sum256(opKey), sha256.Sum256(secKey)
	_, err = db.Collection(lifecyclePolicyCollection).InsertOne(ctx, bson.D{
		{Key: "_id", Value: "staging:" + string(a.Action)},
		{Key: "environment", Value: "staging"}, {Key: "action", Value: string(a.Action)},
		{Key: "state", Value: "active"}, {Key: "generation", Value: int64(1)},
		{Key: "operator_key_sha256", Value: hex.EncodeToString(opHash[:])}, {Key: "security_key_sha256", Value: hex.EncodeToString(secHash[:])},
		{Key: "not_before", Value: now.Add(-time.Hour)}, {Key: "not_after", Value: now.Add(time.Hour)}, {Key: "use_fence", Value: int64(0)},
	})
	if err != nil {
		t.Fatal(err)
	}
	count := func(col *mongo.Collection, filter bson.D) int64 {
		n, err := col.CountDocuments(ctx, filter)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	accounts := db.Collection("pending_accounts")
	for _, tc := range []struct {
		id       string
		bad      any
		original string
		want     error
	}{
		{a.Actor, "user", "admin", ErrApprovalDenied},
		{a.Subject, "admin", "user", ErrConflict},
		{a.Subject, bson.A{"admin", "user"}, "user", ErrConflict},
	} {
		filter := bson.D{{Key: "_id", Value: tc.id}}
		if _, err := accounts.UpdateOne(ctx, filter, bson.D{{Key: "$set", Value: bson.D{{Key: "role", Value: tc.bad}}}}); err != nil {
			t.Fatal(err)
		}
		if err := r.ApplyApprovedNativeLifecycle(ctx, cmd); !errors.Is(err, tc.want) {
			t.Fatal("role drift accepted", err)
		}
		if _, err := accounts.UpdateOne(ctx, filter, bson.D{{Key: "$set", Value: bson.D{{Key: "role", Value: tc.original}}}}); err != nil {
			t.Fatal(err)
		}
	}
	r.afterRevocation = func() error { return errors.New("synthetic rollback") }
	if err := r.ApplyApprovedNativeLifecycle(ctx, cmd); !errors.Is(err, ErrApprovalStore) {
		t.Fatal("rollback failed", err)
	}
	if state, disabled, version := accountState(t, db, a.Subject); state != suspendedState || !disabled || version != a.ExpectedSessionVersion ||
		sessionCount(t, db, a.Subject) != 1 || count(journal, bson.D{}) != 0 ||
		count(tokens, bson.D{{Key: "active", Value: true}}) != 1 {
		t.Fatal("aborted writes leaked")
	}
	r.afterRevocation = nil
	if err := r.ApplyApprovedNativeLifecycle(ctx, cmd); err != nil {
		t.Fatal(err)
	}
	if err := r.ApplyApprovedNativeLifecycle(ctx, cmd); !errors.Is(err, ErrConflict) {
		t.Fatal("retirement replay accepted", err)
	}
	if count(accounts, bson.D{
		{Key: "_id", Value: a.Subject}, {Key: "alias_key", Value: a.ExpectedName}, {Key: "state", Value: retiredState},
		{Key: "credentials_disabled", Value: true}, {Key: "credential_version", Value: a.ExpectedCredentialVersion + 1},
		{Key: "session_version", Value: a.ExpectedSessionVersion + 1},
		{Key: "credential_hash", Value: bson.D{{Key: "$exists", Value: false}}},
		{Key: "recovery_digest", Value: bson.D{{Key: "$exists", Value: false}}},
		{Key: "created_at", Value: bson.D{{Key: "$exists", Value: true}}},
	}) != 1 || sessionCount(t, db, a.Subject) != 0 || sessionCount(t, db, a.Actor) != 1 ||
		count(tokens, bson.D{{Key: "active", Value: false}}) != 1 || count(journal, bson.D{}) != 1 {
		t.Fatal("retirement effects inconsistent")
	}
}
