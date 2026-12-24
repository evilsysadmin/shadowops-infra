package issuance

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/evilsysadmin/shadowops-infra/services/identity/revocation"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func TestAuthenticatedTLSNativeStepUp(t *testing.T) {
	raw := os.Getenv("IDENTITY_RUNTIME_ADMIN_URI")
	if raw == "" {
		t.Skip("disposable TLS replica not configured")
	}
	ca := os.Getenv("IDENTITY_RUNTIME_MONGO_CA_FILE")
	if !strings.HasPrefix(ca, "/tmp/identity-runtime-ci-") {
		t.Fatal("refusing non-fixture CA")
	}
	validate := func(raw, user, auth string) *url.URL {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil || u.Host != "127.0.0.1:27019" || u.Scheme != "mongodb" || u.User == nil ||
			u.User.Username() != user || u.Path != "/shadowops_identity_staging" ||
			u.Query().Get("replicaSet") != "identity-runtime-rs" || u.Query().Get("tls") != "true" ||
			u.Query().Get("directConnection") != "true" || u.Query().Get("authSource") != auth {
			t.Fatal("refusing non-disposable fixture target")
		}
		q := u.Query()
		q.Set("tlsCAFile", ca)
		u.RawQuery = q.Encode()
		return u
	}
	u := validate(raw, "identity_root", "admin")
	readerURL := validate(os.Getenv("IDENTITY_RUNTIME_MONGO_URL"), "identity_runtime", stagingDatabase)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	connect := func(u *url.URL) *mongo.Client {
		t.Helper()
		client, err := mongo.Connect(options.Client().ApplyURI(u.String()))
		if err != nil {
			t.Fatal("fixture connection failed")
		}
		t.Cleanup(func() { _ = client.Disconnect(context.Background()) })
		return client
	}
	root := connect(u)
	stage := root.Database(stagingDatabase)
	var topology struct {
		SetName string   `bson:"setName"`
		Hosts   []string `bson:"hosts"`
	}
	if err := stage.RunCommand(ctx, bson.D{{Key: "hello", Value: 1}}).Decode(&topology); err != nil ||
		topology.SetName != "identity-runtime-rs" || len(topology.Hosts) != 1 || topology.Hosts[0] != "127.0.0.1:27019" {
		t.Fatal("unexpected disposable topology")
	}
	const principal = "native_stepup_test_executor"
	privilege := func(collection string, actions ...string) bson.D {
		return bson.D{
			{Key: "resource", Value: bson.D{{Key: "db", Value: stagingDatabase}, {Key: "collection", Value: collection}}},
			{Key: "actions", Value: actions},
		}
	}
	err := stage.RunCommand(ctx, bson.D{
		{Key: "createRole", Value: principal}, {Key: "roles", Value: bson.A{}},
		{Key: "privileges", Value: bson.A{
			privilege("pending_accounts", "update"), privilege("sessions", "update", "remove"),
			privilege(appTokenCollection, "update"), privilege(nativeStepUpJournal, "insert", "listIndexes"),
		}},
	}).Err()
	if err != nil {
		t.Fatal("disposable step-up role failed")
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal("fixture random credential failed")
	}
	password := hex.EncodeToString(secret[:])
	if err := stage.RunCommand(ctx, bson.D{
		{Key: "createUser", Value: principal}, {Key: "pwd", Value: password},
		{Key: "roles", Value: bson.A{bson.D{{Key: "role", Value: principal}, {Key: "db", Value: stagingDatabase}}}},
	}).Err(); err != nil {
		t.Fatal("fixture user failed")
	}
	u.User = url.UserPassword(principal, password)
	q := u.Query()
	q.Set("authSource", stagingDatabase)
	u.RawQuery = q.Encode()
	writer := connect(u)
	reader := connect(readerURL)
	issuer, err := NewStagingIssuer(ctx, reader)
	if err != nil {
		t.Fatal("runtime reader failed")
	}
	// The separate schema fixture creates the journal; neither runtime nor
	// writer may repair it. The selected live auth source remains read-only
	// for this operation, using the existing native password verifier.
	journal := stage.Collection(nativeStepUpJournal)
	_, err = journal.Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys:    bson.D{{Key: "environment", Value: int32(1)}, {Key: "action", Value: int32(1)}, {Key: "nonce", Value: int32(1)}},
		Options: options.Index().SetName("staging_native_stepup_nonce_unique").SetUnique(true),
	})
	if err != nil {
		t.Fatal("fixture schema failed")
	}
	m, err := NewStagingNativeLifecycle(ctx, issuer, writer)
	if err != nil {
		t.Fatal("exact role constructor failed", err)
	}
	native, err := NewStagingNativeAccounts(ctx, issuer)
	if err != nil {
		t.Fatal(err)
	}
	const candidate = "fixture-native!2026"
	for _, name := range []string{"stepup_tls_admin", "stepup_tls_target"} {
		if _, err := native.Register(ctx, name, candidate); err != nil {
			t.Fatal("fixture registration failed")
		}
	}
	accounts := stage.Collection("pending_accounts")
	// Synthetic admin grant on the disposable root only. No role grant is
	// reachable from the step-up executor.
	if _, err := accounts.UpdateOne(ctx, bson.M{"alias_key": "stepup_tls_admin"}, bson.M{"$set": bson.M{"role": "admin"}}); err != nil {
		t.Fatal("fixture admin setup failed")
	}
	var target struct {
		Subject string `bson:"_id"`
	}
	if err := accounts.FindOne(ctx, bson.M{"alias_key": "stepup_tls_target"}).Decode(&target); err != nil {
		t.Fatal(err)
	}
	handle, err := native.Login(ctx, "stepup_tls_admin", candidate)
	if err != nil {
		t.Fatal(err)
	}
	targetHandle, err := native.Login(ctx, "stepup_tls_target", candidate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Prepare(ctx, targetHandle, target.Subject, revocation.LifecycleSuspend); !errors.Is(err, ErrDenied) {
		t.Fatal("ordinary account prepared action", err)
	}
	p, err := m.Prepare(ctx, handle, target.Subject, revocation.LifecycleSuspend)
	if err != nil {
		t.Fatal(err)
	}
	old := handle
	handle, err = issuer.Refresh(ctx, handle)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Execute(ctx, handle, p.Challenge, p.Name, candidate); !errors.Is(err, ErrLifecycleConflict) {
		t.Fatal("challenge survived rotation in a new session", err)
	}
	if err := m.Execute(ctx, old, p.Challenge, p.Name, candidate); !errors.Is(err, ErrDenied) {
		t.Fatal("old session survived rotation", err)
	}
	for i, action := range []revocation.LifecycleAction{revocation.LifecycleSuspend, revocation.LifecycleReactivate, revocation.LifecycleRevoke, revocation.LifecycleSuspend, revocation.LifecycleRetire} {
		p, err := m.Prepare(ctx, handle, target.Subject, action)
		if err != nil {
			t.Fatal("prepare failed", err)
		}
		if i == 0 {
			m.afterRevocation = func() error { return errors.New("synthetic rollback") }
			if err := m.Execute(ctx, handle, p.Challenge, p.Name, candidate); !errors.Is(err, ErrStore) {
				t.Fatal("rollback failed", err)
			}
			m.afterRevocation = nil
		}
		if err := m.Execute(ctx, handle, p.Challenge, p.Name, candidate); err != nil {
			t.Fatal("exact step-up role failed", err)
		}
		if err := m.Execute(ctx, handle, p.Challenge, p.Name, candidate); !errors.Is(err, ErrLifecycleConflict) {
			t.Fatal("replayed challenge accepted", err)
		}
	}
	count, err := journal.CountDocuments(ctx, bson.D{{Key: "subject", Value: target.Subject}})
	if err != nil || count != 5 {
		t.Fatal("journal mismatch")
	}
	if _, err := native.Login(ctx, "stepup_tls_target", candidate); !errors.Is(err, ErrDenied) {
		t.Fatal("retired credential remained usable")
	}
	denied := func(label string, err error) {
		t.Helper()
		var command mongo.CommandError
		if !errors.As(err, &command) || command.Code != 13 {
			t.Fatalf("%s: expected Unauthorized (13), got %T", label, err)
		}
		t.Logf("DENIED %s", label)
	}
	limited := writer.Database(stagingDatabase)
	denied("read account/hash", limited.Collection("pending_accounts").FindOne(ctx, bson.D{}).Err())
	_, err = limited.Collection("pending_accounts").DeleteOne(ctx, bson.M{"_id": target.Subject})
	denied("hard delete account", err)
	_, err = limited.Collection("pending_accounts").InsertOne(ctx, bson.M{"_id": "forbidden-fixture"})
	denied("create account", err)
	denied("read step-up journal", limited.Collection(nativeStepUpJournal).FindOne(ctx, bson.D{}).Err())
	_, err = limited.Collection(nativeStepUpJournal).UpdateMany(ctx, bson.D{}, bson.M{"$set": bson.M{"tampered": true}})
	denied("overwrite step-up journal", err)
	_, err = limited.Collection(nativeStepUpJournal).DeleteMany(ctx, bson.D{})
	denied("delete step-up journal", err)
	_, err = limited.Collection(nativeStepUpJournal).Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "unsafe", Value: 1}}})
	denied("step-up journal DDL", err)
	_, err = limited.Collection("admin_native_lifecycle_policy").InsertOne(ctx, bson.M{"_id": "forbidden-fixture"})
	denied("enroll dual-signer policy", err)
	_, err = limited.Collection("admin_role_signer_policy").UpdateOne(ctx, bson.D{}, bson.M{"$set": bson.M{"state": "active"}})
	denied("modify role signer policy", err)
	_, err = limited.Collection("sessions").InsertOne(ctx, bson.M{"_id": "forbidden-fixture"})
	denied("create session", err)
	_, err = limited.Collection(appTokenCollection).InsertOne(ctx, bson.M{"_id": "forbidden-fixture"})
	denied("create application token", err)
	game := writer.Database("shadowops_lifecycle_fixture_game").Collection("saves")
	denied("read saves", game.FindOne(ctx, bson.D{}).Err())
	_, err = game.DeleteMany(ctx, bson.D{})
	denied("delete saves", err)
}
