package revocation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// This test runs the real Go executor with an exact collection-scoped role,
// on the same disposable SCRAM/TLS replica as the runtime gate.
func TestAuthenticatedTLSNativeLifecycle(t *testing.T) {
	raw := os.Getenv("IDENTITY_RUNTIME_ADMIN_URI")
	if raw == "" {
		t.Skip("disposable TLS replica not configured")
	}
	u, err := url.Parse(raw)
	ca := os.Getenv("IDENTITY_RUNTIME_MONGO_CA_FILE")
	if err != nil || u.Host != "127.0.0.1:27019" || u.Scheme != "mongodb" || u.User == nil ||
		u.User.Username() != "identity_root" || u.Path != "/shadowops_identity_staging" ||
		u.Query().Get("replicaSet") != "identity-runtime-rs" || u.Query().Get("tls") != "true" ||
		u.Query().Get("directConnection") != "true" || u.Query().Get("authSource") != "admin" ||
		!strings.HasPrefix(ca, "/tmp/identity-runtime-ci-") {
		t.Fatal("refusing non-disposable fixture target")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	q := u.Query()
	q.Set("tlsCAFile", ca)
	u.RawQuery = q.Encode()
	root, err := mongo.Connect(options.Client().ApplyURI(u.String()))
	if err != nil {
		t.Fatal("fixture connection failed")
	}
	defer root.Disconnect(context.Background())
	stage := root.Database(StagingDatabase)
	// Verify the topology before the first fixture write.
	var topology struct {
		SetName string   `bson:"setName"`
		Hosts   []string `bson:"hosts"`
	}
	if err := stage.RunCommand(ctx, bson.D{{Key: "hello", Value: 1}}).Decode(&topology); err != nil ||
		topology.SetName != "identity-runtime-rs" || len(topology.Hosts) != 1 || topology.Hosts[0] != "127.0.0.1:27019" {
		t.Fatal("unexpected disposable topology")
	}
	const principal = "native_lifecycle_test_executor"
	privilege := func(collection string, actions ...string) bson.D {
		return bson.D{
			{Key: "resource", Value: bson.D{{Key: "db", Value: StagingDatabase}, {Key: "collection", Value: collection}}},
			{Key: "actions", Value: actions},
		}
	}
	// The root only provisions a temporary exact fixture. No collection read
	// privileges or role inheritance; no write privileges on other databases.
	err = stage.RunCommand(ctx, bson.D{
		{Key: "createRole", Value: principal}, {Key: "roles", Value: bson.A{}},
		{Key: "privileges", Value: bson.A{
			privilege("pending_accounts", "update"), privilege("sessions", "remove"),
			privilege(lifecycleTokenCollection, "update"), privilege(lifecyclePolicyCollection, "update"),
			privilege(lifecycleJournalCollection, "insert", "listIndexes"),
		}},
	}).Err()
	if err != nil {
		t.Fatal("create disposable role failed")
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal("fixture random credential failed")
	}
	password := hex.EncodeToString(secret[:])
	if err := stage.RunCommand(ctx, bson.D{
		{Key: "createUser", Value: principal}, {Key: "pwd", Value: password},
		{Key: "roles", Value: bson.A{bson.D{{Key: "role", Value: principal}, {Key: "db", Value: StagingDatabase}}}},
	}).Err(); err != nil {
		t.Fatal("create disposable user failed")
	}
	u.User = url.UserPassword(principal, password)
	q.Set("authSource", StagingDatabase)
	u.RawQuery = q.Encode()
	client, err := mongo.Connect(options.Client().ApplyURI(u.String()))
	if err != nil {
		t.Fatal("fixture executor connection failed")
	}
	defer client.Disconnect(context.Background())
	limited := client.Database(StagingDatabase)
	journal := stage.Collection(lifecycleJournalCollection)
	_, err = journal.Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys: requiredJournalKeys(), Options: options.Index().SetName(lifecycleJournalIndex).SetUnique(true),
	})
	if err != nil {
		t.Fatal("fixture journal schema failed")
	}

	_, signed, actor, target, _, op, sec := lifecycleFixture(t, LifecycleSuspend, activeState)
	actor.Subject, target.Subject = "f1111111-1111-4111-8111-111111111111", "f2222222-2222-4222-8222-222222222222"
	actor.Name, target.Name = "lifecycle_tls_admin", "lifecycle_tls_target"
	a := signed.Approval
	now := time.Now().UTC()
	a.Actor, a.Subject, a.ExpectedName, a.Confirmation = actor.Subject, target.Subject, target.Name, target.Name
	a.IssuedAt, a.ExpiresAt = now.Unix(), now.Add(5*time.Minute).Unix()
	for _, row := range []LifecycleAccount{actor, target} {
		_, err := stage.Collection("pending_accounts").InsertOne(ctx, bson.D{
			{Key: "_id", Value: row.Subject}, {Key: "environment", Value: row.Environment},
			{Key: "source", Value: row.Source}, {Key: "role", Value: row.Role}, {Key: "alias_key", Value: row.Name},
			{Key: "state", Value: row.State}, {Key: "credentials_disabled", Value: row.CredentialsDisabled},
			{Key: "credential_version", Value: row.CredentialVersion}, {Key: "session_version", Value: row.SessionVersion},
			{Key: "credential_hash", Value: "synthetic-only"}, {Key: "recovery_digest", Value: strings.Repeat("a", 64)},
			{Key: "created_at", Value: now},
		})
		if err != nil {
			t.Fatal("fixture account provisioning failed")
		}
	}
	opKey, secKey := op.Public().(ed25519.PublicKey), sec.Public().(ed25519.PublicKey)
	opHash, secHash := sha256.Sum256(opKey), sha256.Sum256(secKey)
	for _, action := range []LifecycleAction{LifecycleSuspend, LifecycleReactivate, LifecycleRevoke, LifecycleRetire} {
		_, err := stage.Collection(lifecyclePolicyCollection).InsertOne(ctx, bson.D{
			{Key: "_id", Value: "staging:" + string(action)}, {Key: "environment", Value: "staging"},
			{Key: "action", Value: string(action)}, {Key: "state", Value: "active"}, {Key: "generation", Value: int64(1)},
			{Key: "operator_key_sha256", Value: hex.EncodeToString(opHash[:])}, {Key: "security_key_sha256", Value: hex.EncodeToString(secHash[:])},
			{Key: "not_before", Value: now.Add(-time.Hour)}, {Key: "not_after", Value: now.Add(time.Hour)}, {Key: "use_fence", Value: int64(0)},
		})
		if err != nil {
			t.Fatal("fixture signer policy failed")
		}
	}
	addSession(t, stage, target.Subject, target.SessionVersion, 93)
	addSession(t, stage, actor.Subject, actor.SessionVersion, 94)
	if _, err := stage.Collection(lifecycleTokenCollection).InsertOne(ctx, bson.D{
		{Key: "_id", Value: "native-lifecycle-tls-token"}, {Key: "issuer", Value: lifecycleIssuer},
		{Key: "subject", Value: target.Subject}, {Key: "active", Value: true},
	}); err != nil {
		t.Fatal("fixture token failed")
	}

	r, err := NewStagingNativeLifecycleExecutor(ctx, client, opKey, secKey)
	if err != nil {
		t.Fatal("exact role failed constructor", err)
	}
	for i, action := range []LifecycleAction{LifecycleSuspend, LifecycleReactivate, LifecycleRevoke, LifecycleSuspend, LifecycleRetire} {
		a.Action = action
		a.Nonce = strings.Repeat(string(rune('a'+i)), 32)
		cmd := signLifecycle(t, a, op, sec)
		if err := r.ApplyApprovedNativeLifecycle(ctx, cmd); err != nil {
			t.Fatalf("exact role failed %s: %v", action, err)
		}
		a.ExpectedState, _ = lifecycleTransition(action, a.ExpectedState)
		a.ExpectedSessionVersion++
		if state, disabled, version := accountState(t, stage, target.Subject); state != a.ExpectedState || disabled != (state != activeState) || version != a.ExpectedSessionVersion {
			t.Fatal("wrong committed state")
		}
	}
	if sessionCount(t, stage, target.Subject) != 0 || sessionCount(t, stage, actor.Subject) != 1 {
		t.Fatal("incorrect session isolation")
	}
	count, err := journal.CountDocuments(ctx, bson.D{{Key: "actor", Value: actor.Subject}})
	if err != nil || count != 5 {
		t.Fatal("missing audit events")
	}

	denied := func(label string, err error) {
		t.Helper()
		var command mongo.CommandError
		if !errors.As(err, &command) || command.Code != 13 {
			t.Fatalf("%s: expected Unauthorized (13), got %T", label, err)
		}
		t.Logf("DENIED %s", label)
	}
	accounts := limited.Collection("pending_accounts")
	denied("read account/hash", accounts.FindOne(ctx, bson.D{{Key: "_id", Value: actor.Subject}}).Err())
	_, err = accounts.DeleteOne(ctx, bson.D{{Key: "_id", Value: target.Subject}})
	denied("hard delete account", err)
	_, err = accounts.InsertOne(ctx, bson.D{{Key: "_id", Value: "forbidden-fixture"}})
	denied("create account", err)
	policy := limited.Collection(lifecyclePolicyCollection)
	_, err = policy.InsertOne(ctx, bson.D{{Key: "_id", Value: "forbidden-fixture"}})
	denied("enroll policy", err)
	_, err = policy.DeleteOne(ctx, bson.D{{Key: "_id", Value: "staging:" + string(LifecycleRetire)}})
	denied("delete policy", err)
	denied("read policy", policy.FindOne(ctx, bson.D{}).Err())
	audit := limited.Collection(lifecycleJournalCollection)
	denied("read audit", audit.FindOne(ctx, bson.D{}).Err())
	_, err = audit.UpdateMany(ctx, bson.D{}, bson.D{{Key: "$set", Value: bson.D{{Key: "tampered", Value: true}}}})
	denied("overwrite audit", err)
	_, err = audit.DeleteMany(ctx, bson.D{})
	denied("delete audit", err)
	_, err = audit.Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "unsafe", Value: 1}}})
	denied("audit DDL", err)
	_, err = limited.Collection(signerPolicyCollection).UpdateOne(ctx, bson.D{}, bson.D{{Key: "$set", Value: bson.D{{Key: "state", Value: "active"}}}})
	denied("modify existing suspension policy", err)
	_, err = limited.Collection("sessions").InsertOne(ctx, bson.D{{Key: "_id", Value: "forbidden-fixture"}})
	denied("create session", err)
	_, err = limited.Collection(lifecycleTokenCollection).InsertOne(ctx, bson.D{{Key: "_id", Value: "forbidden-fixture"}})
	denied("create application token", err)
	game := client.Database("shadowops_lifecycle_fixture_game").Collection("saves")
	denied("read unrelated game data", game.FindOne(ctx, bson.D{}).Err())
	_, err = game.UpdateMany(ctx, bson.D{}, bson.D{{Key: "$set", Value: bson.D{{Key: "tampered", Value: true}}}})
	denied("modify unrelated game data", err)
	_, err = game.DeleteMany(ctx, bson.D{})
	denied("delete unrelated game data", err)
}
