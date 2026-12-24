package runtime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/evilsysadmin/shadowops-infra/services/identity/issuance"
	"github.com/evilsysadmin/shadowops-infra/services/identity/websession"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func TestServiceRuntimeNativeLifecycleExplicitOptIn(t *testing.T) {
	cfg := runtimeFixture(t)
	cfg.AdminInventoryMongoURI = os.Getenv("IDENTITY_RUNTIME_INVENTORY_URI")
	checkLocalRuntimeURI(t, cfg.AdminInventoryMongoURI)
	adminURI := os.Getenv("IDENTITY_RUNTIME_ADMIN_URI")
	checkLocalRuntimeURI(t, adminURI)
	u, err := url.Parse(adminURI)
	if err != nil || u.User.Username() != "identity_root" || u.Query().Get("authSource") != "admin" ||
		!strings.HasPrefix(os.Getenv("IDENTITY_RUNTIME_MONGO_CA_FILE"), "/tmp/identity-runtime-ci-") {
		t.Fatal("refusing non-disposable fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	_, _, tlsConfig, err := cfg.validate(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	root, err := mongo.Connect(options.Client().ApplyURI(adminURI).SetTLSConfig(tlsConfig))
	if err != nil {
		t.Fatal("fixture root unavailable")
	}
	defer root.Disconnect(context.Background())
	stage := root.Database(serviceDatabase)
	var topology struct {
		SetName string   `bson:"setName"`
		Hosts   []string `bson:"hosts"`
	}
	if err := stage.RunCommand(ctx, bson.D{{Key: "hello", Value: 1}}).Decode(&topology); err != nil ||
		topology.SetName != "identity-runtime-rs" || len(topology.Hosts) != 1 || topology.Hosts[0] != "127.0.0.1:27019" {
		t.Fatal("unexpected disposable topology")
	}
	const principal = "native_stepup_runtime_fixture"
	const collection = "admin_native_stepup_journal"
	priv := func(c string, actions ...string) bson.D {
		return bson.D{
			{Key: "resource", Value: bson.D{{Key: "db", Value: serviceDatabase}, {Key: "collection", Value: c}}},
			{Key: "actions", Value: actions},
		}
	}
	if err := stage.RunCommand(ctx, bson.D{
		{Key: "createRole", Value: principal}, {Key: "roles", Value: bson.A{}},
		{Key: "privileges", Value: bson.A{
			priv("pending_accounts", "update"), priv("sessions", "update", "remove"),
			priv("staging_cka_tokens", "update"), priv(collection, "insert", "listIndexes"),
		}},
	}).Err(); err != nil {
		t.Fatal("fixture role failed")
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	pwd := hex.EncodeToString(secret[:])
	if err := stage.RunCommand(ctx, bson.D{
		{Key: "createUser", Value: principal}, {Key: "pwd", Value: pwd},
		{Key: "roles", Value: bson.A{bson.D{{Key: "role", Value: principal}, {Key: "db", Value: serviceDatabase}}}},
	}).Err(); err != nil {
		t.Fatal("fixture user failed")
	}
	u.User = url.UserPassword(principal, pwd)
	q := u.Query()
	q.Set("authSource", serviceDatabase)
	u.RawQuery = q.Encode()
	cfg.AdminLifecycleMongoURI = u.String()
	journal := stage.Collection(collection)
	if err := journal.Drop(ctx); err != nil {
		t.Fatal("fixture journal reset failed")
	}
	if err := PreflightStagingConnections(ctx, cfg); err == nil {
		t.Fatal("missing journal preflight accepted")
	}
	on := cfg
	on.AdminLifecycleEnabled = true
	if service, err := NewStagingService(ctx, on); err == nil || service != nil {
		t.Fatal("missing journal activation accepted")
	}
	_, err = journal.Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys:    bson.D{{Key: "environment", Value: int32(1)}, {Key: "action", Value: int32(1)}, {Key: "nonce", Value: int32(1)}},
		Options: options.Index().SetName("staging_native_stepup_nonce_unique").SetUnique(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := PreflightStagingConnections(ctx, cfg); err != nil {
		t.Fatal("staged writer preflight failed", err)
	}
	for _, badURI := range []string{adminURI, os.Getenv("IDENTITY_RUNTIME_BROAD_URI"), os.Getenv("IDENTITY_RUNTIME_INCOMPLETE_URI")} {
		checkLocalRuntimeURI(t, badURI)
		bad := on
		bad.AdminLifecycleMongoURI = badURI
		if err := PreflightStagingConnections(ctx, bad); err == nil {
			t.Fatal("over/under-scoped writer preflight accepted")
		}
		if service, err := NewStagingService(ctx, bad); err == nil || service != nil {
			t.Fatal("over/under-scoped writer mount accepted")
		}
	}
	run := func(c ServiceConfig, enabled bool) {
		t.Helper()
		service, err := NewStagingService(ctx, c)
		if err != nil {
			t.Fatal("runtime start failed", err)
		}
		defer service.Client.Disconnect(context.Background())
		defer service.AdminClient.Disconnect(context.Background())
		if (service.LifecycleClient != nil) != enabled {
			t.Fatal("writer connected despite disabled route or not connected when enabled")
		}
		if service.LifecycleClient != nil {
			defer service.LifecycleClient.Disconnect(context.Background())
		}
		server := httptest.NewTLSServer(service.Server.Handler)
		defer server.Close()
		request := func(path, body string, cookie *http.Cookie, want int) (*http.Response, []byte) {
			t.Helper()
			r, err := http.NewRequest(http.MethodPost, server.URL+path, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			r.Host = serviceHost
			r.Header.Set("Origin", "https://"+serviceHost)
			r.Header.Set("Content-Type", "application/json")
			if cookie != nil {
				r.AddCookie(cookie)
			}
			response, err := server.Client().Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != want {
				t.Fatalf("%s: got %d want %d", path, response.StatusCode, want)
			}
			var data json.RawMessage
			if want == 200 {
				if err := json.NewDecoder(response.Body).Decode(&data); err != nil {
					t.Fatal(err)
				}
			}
			return response, data
		}
		if !enabled {
			request(websession.AdminLifecyclePreparePath, "{}", nil, 404)
			request(websession.AdminLifecycleExecutePath, "{}", nil, 404)
			return
		}
		request(websession.AdminLifecyclePreparePath, "{}", nil, 401)
		request(websession.AdminLifecycleExecutePath, "{}", nil, 401)
		const password = "runtime-fixture-stepup!2026"
		for _, name := range []string{"runtime_stepup_admin", "runtime_stepup_target"} {
			body, _ := json.Marshal(map[string]string{"username": name, "password": password, "inviteCode": "synthetic-runtime-invite-2026"})
			request("/api/identity/register", string(body), nil, 201)
		}
		// Root grant is a synthetic fixture only, not a feature of this route.
		if _, err := stage.Collection("pending_accounts").UpdateOne(ctx, bson.M{"alias_key": "runtime_stepup_admin"}, bson.M{"$set": bson.M{"role": "admin"}}); err != nil {
			t.Fatal(err)
		}
		var target struct {
			Subject string `bson:"_id"`
		}
		if err := stage.Collection("pending_accounts").FindOne(ctx, bson.M{"alias_key": "runtime_stepup_target"}).Decode(&target); err != nil {
			t.Fatal(err)
		}
		login, _ := json.Marshal(map[string]string{"username": "runtime_stepup_admin", "password": password})
		response, _ := request("/api/identity/login", string(login), nil, 204)
		cookies := response.Cookies()
		if len(cookies) != 1 {
			t.Fatal("missing admin cookie")
		}
		prepare, _ := json.Marshal(map[string]string{"subject": target.Subject, "action": "native-retire"})
		_, data := request(websession.AdminLifecyclePreparePath, string(prepare), cookies[0], 200)
		var preview issuance.NativeLifecyclePreview
		if err := json.Unmarshal(data, &preview); err != nil || preview.Challenge == "" {
			t.Fatal("invalid challenge")
		}
		execute, _ := json.Marshal(map[string]string{"challenge": preview.Challenge, "confirmation": preview.Name, "password": password})
		request(websession.AdminLifecycleExecutePath, string(execute), cookies[0], 204)
		count, err := journal.CountDocuments(ctx, bson.M{"subject": target.Subject, "action": "native-retire"})
		if err != nil || count != 1 {
			t.Fatal("runtime lifecycle audit missing")
		}
	}
	run(cfg, false)
	run(on, true)
}
