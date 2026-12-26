package websession

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/evilsysadmin/shadowops-infra/services/identity/issuance"
	"github.com/evilsysadmin/shadowops-infra/services/identity/revocation"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func TestNativeLifecycleHTTPConfirmedStepUp(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	native, err := issuance.NewStagingNativeAccounts(ctx, f.issuer)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"fixture_admin", "fixture_target"} {
		if _, err := native.Register(ctx, name, testPassword); err != nil {
			t.Fatal(err)
		}
	}
	accounts := f.db.Collection("pending_accounts")
	if _, err := accounts.UpdateOne(ctx, bson.M{"alias_key": "fixture_admin"}, bson.M{"$set": bson.M{"role": "admin"}}); err != nil {
		t.Fatal(err)
	}
	actorHandle, err := native.Login(ctx, "fixture_admin", testPassword)
	if err != nil {
		t.Fatal(err)
	}
	targetHandle, err := native.Login(ctx, "fixture_target", testPassword)
	if err != nil {
		t.Fatal(err)
	}
	subjects := map[string]string{}
	for _, name := range []string{"fixture_admin", "fixture_target"} {
		var row struct {
			Subject string `bson:"_id"`
		}
		if err := accounts.FindOne(ctx, bson.M{"alias_key": name}).Decode(&row); err != nil {
			t.Fatal(err)
		}
		subjects[name] = row.Subject
	}
	journal := f.db.Collection("admin_native_stepup_journal")
	if err := journal.Drop(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Drop(context.Background()) })
	_, err = journal.Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys:    bson.D{{Key: "environment", Value: int32(1)}, {Key: "action", Value: int32(1)}, {Key: "nonce", Value: int32(1)}},
		Options: options.Index().SetName("staging_native_stepup_nonce_unique").SetUnique(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	writer, err := mongo.Connect(options.Client().ApplyURI(replicaURL))
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Disconnect(ctx)
	s := &Service{browser: f.h}
	h, err := s.NewStagingAdminLifecycleHandler(ctx, writer)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(h)
	defer server.Close()
	request := func(path, handle, origin string, body any, status int) []byte {
		t.Helper()
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequest(http.MethodPost, server.URL+path, strings.NewReader(string(payload)))
		if err != nil {
			t.Fatal(err)
		}
		r.Host = stagingHost
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		if handle != "" {
			r.AddCookie(&http.Cookie{Name: CookieName, Value: handle})
		}
		res, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != status || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("path %s got %d want %d", path, res.StatusCode, status)
		}
		if status != 200 {
			return nil
		}
		var data json.RawMessage
		if err := json.NewDecoder(res.Body).Decode(&data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	target := subjects["fixture_target"]
	body := map[string]any{"subject": target}
	request(AdminLifecyclePreparePath, "", StagingOrigin, body, 401)
	request(AdminLifecyclePreparePath, targetHandle, StagingOrigin, body, 401)
	request(AdminLifecyclePreparePath, actorHandle, "https://staging.shadowops.dpdns.org", body, 403)
	request(AdminLifecyclePreparePath, actorHandle, StagingOrigin, map[string]string{"subject": target, "role": "admin"}, 400)
	var own issuance.NativeLifecyclePreview
	if err := json.Unmarshal(request(AdminLifecyclePreparePath, actorHandle, StagingOrigin,
		map[string]string{"subject": subjects["fixture_admin"]}, 200), &own); err != nil || len(own.Actions) != 0 {
		t.Fatal("administrator not protected")
	}
	prepare := func(action revocation.LifecycleAction) issuance.NativeLifecyclePreview {
		t.Helper()
		var p issuance.NativeLifecyclePreview
		b := map[string]any{"subject": target, "action": action}
		if err := json.Unmarshal(request(AdminLifecyclePreparePath, actorHandle, StagingOrigin, b, 200), &p); err != nil ||
			p.Subject != target || p.Name != "fixture_target" || p.Challenge == "" || p.ExpiresAt == "" {
			t.Fatal("invalid challenge")
		}
		return p
	}
	execute := func(p issuance.NativeLifecyclePreview, alias, password string, status int) {
		t.Helper()
		request(AdminLifecycleExecutePath, actorHandle, StagingOrigin,
			map[string]string{"challenge": p.Challenge, "confirmation": alias, "password": password}, status)
	}
	p := prepare(revocation.LifecycleSuspend)
	execute(p, "wrong_name", testPassword, 409)
	execute(p, p.Name, "incorrect", 401)
	execute(p, p.Name, testPassword, 204)
	execute(p, p.Name, testPassword, 409)
	if _, err := native.Login(ctx, "fixture_target", testPassword); err == nil {
		t.Fatal("suspended credentials accepted")
	}
	p = prepare(revocation.LifecycleReactivate)
	execute(p, p.Name, testPassword, 204)
	if _, err := native.Login(ctx, "fixture_target", testPassword); err != nil {
		t.Fatal("reactivation failed")
	}
	p = prepare(revocation.LifecycleRevoke)
	execute(p, p.Name, testPassword, 204)
	if _, err := native.Login(ctx, "fixture_target", testPassword); err != nil {
		t.Fatal("target active session failed before direct retirement")
	}
	p = prepare(revocation.LifecycleRetire)
	execute(p, p.Name, testPassword, 204)
	if _, err := native.Login(ctx, "fixture_target", testPassword); err == nil {
		t.Fatal("retired credential accepted")
	}
	if _, err := native.Register(ctx, "fixture_target", testPassword); err == nil {
		t.Fatal("retired alias recycled")
	}
	var current issuance.NativeLifecyclePreview
	if err := json.Unmarshal(request(AdminLifecyclePreparePath, actorHandle, StagingOrigin, body, 200), &current); err != nil ||
		current.State != "admin-retired" || len(current.Actions) != 0 {
		t.Fatal("retirement not terminal")
	}
	count, err := journal.CountDocuments(ctx, bson.M{"actor": subjects["fixture_admin"], "subject": target})
	if err != nil || count != 4 {
		t.Fatal("missing or duplicate audit")
	}
}
