package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/evilsysadmin/shadowops-infra/services/identity/issuance"
	"github.com/evilsysadmin/shadowops-infra/services/identity/revocation"
	"github.com/evilsysadmin/shadowops-infra/services/identity/websession"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
)

const ServiceAddress = ":9443"
const serviceHost = "id-staging.shadowops.dpdns.org"
const serviceDatabase = "shadowops_identity_staging"

// BuildSHA is stamped by the trusted image builder; it contains no secret.
var BuildSHA = "development"

var ErrServiceUnavailable = errors.New("staging Identity service unavailable")

// ServiceConfig is a single private, operator-provisioned staging bundle.
// No private value is accepted from an HTTP request or emitted by diagnostics.
type ServiceConfig struct {
	Environment                 string                         `json:"environment"`
	RegistrationInviteSHA256    string                         `json:"registration_invite_sha256,omitempty"`
	MongoPrivilegeMode          string                         `json:"mongo_privilege_mode,omitempty"`
	MongoURI                    string                         `json:"mongo_uri"`
	MongoCA                     string                         `json:"mongo_ca_pem"`
	SigningSeed                 string                         `json:"signing_seed"`
	TLSCertificate              string                         `json:"tls_certificate_pem"`
	TLSPrivateKey               string                         `json:"tls_private_key_pem"`
	Consumers                   websession.ConsumerCredentials `json:"consumers"`
	RegisteredOrigins           websession.RegisteredOrigins   `json:"registered_origins,omitempty"`
	AdminAliasCredential        string                         `json:"chronicles_admin_alias_credential,omitempty"`
	AdminInventoryMongoURI      string                         `json:"admin_inventory_mongo_uri,omitempty"`
	AdminInventoryRecentAccess  bool                           `json:"admin_inventory_recent_access,omitempty"`
	AdminInventoryAccessHistory bool                           `json:"admin_inventory_access_history,omitempty"`
	AdminLifecycleEnabled       bool                           `json:"admin_lifecycle_enabled,omitempty"`
	AdminLifecycleMongoURI      string                         `json:"admin_lifecycle_mongo_uri,omitempty"`
}

func LoadServiceConfig(filename string) (ServiceConfig, error) {
	if !filepath.IsAbs(filename) {
		return ServiceConfig{}, ErrUnsafeConfiguration
	}
	info, err := os.Lstat(filename)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 131072 {
		return ServiceConfig{}, ErrUnsafeConfiguration
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		return ServiceConfig{}, ErrUnsafeConfiguration
	}
	defer clear(data)
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var cfg ServiceConfig
	if d.Decode(&cfg) != nil {
		return ServiceConfig{}, ErrUnsafeConfiguration
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return ServiceConfig{}, ErrUnsafeConfiguration
	}
	if _, _, _, err := cfg.validate(time.Now()); err != nil {
		return ServiceConfig{}, err
	}
	return cfg, nil
}

func (cfg ServiceConfig) validate(now time.Time) ([]byte, tls.Certificate, *tls.Config, error) {
	bad := func() ([]byte, tls.Certificate, *tls.Config, error) {
		return nil, tls.Certificate{}, nil, ErrUnsafeConfiguration
	}
	if cfg.Environment != "staging" || len(cfg.Consumers)-len(cfg.RegisteredOrigins) > 9 || websession.ValidateStagingConsumers(cfg.Consumers, cfg.RegisteredOrigins) != nil {
		return bad()
	}
	if _, err := websession.ParseRegistrationInvite(cfg.RegistrationInviteSHA256); err != nil {
		return bad()
	}
	if cfg.MongoPrivilegeMode != "" && cfg.MongoPrivilegeMode != "database-scoped" {
		return bad()
	}
	if cfg.MongoPrivilegeMode == "database-scoped" && cfg.AdminInventoryRecentAccess {
		return bad()
	}
	if cfg.AdminInventoryRecentAccess && cfg.AdminInventoryMongoURI == "" {
		return bad()
	}
	if cfg.AdminInventoryAccessHistory && cfg.AdminInventoryMongoURI == "" {
		return bad()
	}
	seed, err := base64.RawURLEncoding.DecodeString(cfg.SigningSeed)
	if err != nil || len(seed) != 32 || base64.RawURLEncoding.EncodeToString(seed) != cfg.SigningSeed {
		return bad()
	}
	if cfg.AdminAliasCredential != "" {
		if _, valid := adminAliasCredentialDigest(cfg.AdminAliasCredential); !valid {
			return bad()
		}
	}
	u, err := url.Parse(cfg.MongoURI)
	if err != nil || (u.Scheme != "mongodb" && u.Scheme != "mongodb+srv") || u.Host == "" || u.User == nil {
		return bad()
	}
	if u.Path != "" && u.Path != "/" && u.Path != "/"+serviceDatabase {
		return bad()
	}
	for key, values := range u.Query() {
		switch strings.ToLower(key) {
		case "tls", "ssl":
			if len(values) != 1 || values[0] != "true" {
				return bad()
			}
		case "tlsinsecure", "tlsallowinvalidcertificates", "tlsallowinvalidhostnames", "tlsdisableocspendpointcheck":
			return bad()
		}
	}
	if cfg.AdminInventoryMongoURI != "" {
		adminURL, err := url.Parse(cfg.AdminInventoryMongoURI)
		if err != nil || adminURL.Scheme != u.Scheme || adminURL.Host != u.Host || adminURL.User == nil || adminURL.User.Username() == "" || adminURL.User.Username() == u.User.Username() || (adminURL.Path != "" && adminURL.Path != "/" && adminURL.Path != "/"+serviceDatabase) {
			return bad()
		}
		for key, values := range adminURL.Query() {
			switch strings.ToLower(key) {
			case "tls", "ssl":
				if len(values) != 1 || values[0] != "true" {
					return bad()
				}
			case "tlsinsecure", "tlsallowinvalidcertificates", "tlsallowinvalidhostnames", "tlsdisableocspendpointcheck":
				return bad()
			}
		}
	}
	if !validLifecycleConfiguration(cfg, u) {
		return bad()
	}
	certificate, err := tls.X509KeyPair([]byte(cfg.TLSCertificate), []byte(cfg.TLSPrivateKey))
	if err != nil || len(certificate.Certificate) == 0 {
		return bad()
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != serviceHost || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return bad()
	}
	if key, ok := leaf.PublicKey.(ed25519.PublicKey); ok && bytes.Equal(key, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)) {
		return bad()
	}
	var roots *x509.CertPool
	if cfg.MongoCA != "" {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(cfg.MongoCA)) {
			return bad()
		}
	}
	return seed, certificate, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, nil
}

// validLifecycleConfiguration requires exact collection-scoped runtime and
// inventory principals. A database-scoped readWrite user could overwrite the
// append-only step-up journal; that deployment mode cannot enable management.
func validLifecycleConfiguration(cfg ServiceConfig, runtimeURL *url.URL) bool {
	if cfg.AdminLifecycleMongoURI == "" {
		return !cfg.AdminLifecycleEnabled
	}
	if cfg.MongoPrivilegeMode != "" || cfg.AdminInventoryMongoURI == "" || runtimeURL == nil || runtimeURL.User == nil {
		return false
	}
	writer, err := url.Parse(cfg.AdminLifecycleMongoURI)
	inventory, inventoryErr := url.Parse(cfg.AdminInventoryMongoURI)
	if err != nil || inventoryErr != nil || inventory.User == nil || writer.User == nil || writer.User.Username() == "" ||
		writer.Scheme != runtimeURL.Scheme || writer.Host != runtimeURL.Host || writer.User.Username() == runtimeURL.User.Username() ||
		writer.User.Username() == inventory.User.Username() || writer.Fragment != "" ||
		(writer.Path != "" && writer.Path != "/" && writer.Path != "/"+serviceDatabase) {
		return false
	}
	pwd, ok := writer.User.Password()
	runtimePassword, _ := runtimeURL.User.Password()
	inventoryPassword, _ := inventory.User.Password()
	if !ok || pwd == "" || pwd == runtimePassword || pwd == inventoryPassword {
		return false
	}
	query, err := url.ParseQuery(writer.RawQuery)
	if err != nil {
		return false
	}
	seen := map[string]bool{}
	tlsEnabled := false
	for key, values := range query {
		name := strings.ToLower(key)
		if seen[name] || len(values) != 1 || values[0] == "" {
			return false
		}
		seen[name] = true
		switch name {
		case "tls", "ssl":
			if tlsEnabled || values[0] != "true" {
				return false
			}
			tlsEnabled = true
		case "authsource":
			if values[0] != "admin" && values[0] != serviceDatabase {
				return false
			}
		case "replicaset", "directconnection", "retrywrites", "w", "appname":
		default:
			return false
		}
	}
	return tlsEnabled
}

type RunningService struct {
	Server          *http.Server
	Client          *mongo.Client
	AdminClient     *mongo.Client
	LifecycleClient *mongo.Client
	Certificate     tls.Certificate
}

// NewStagingService refuses unauthenticated/admin Mongo clients and requires
// a writable replica set before wiring any account/login route. The operator
// must provision the exact three-collection application role separately.
func NewStagingService(ctx context.Context, cfg ServiceConfig) (*RunningService, error) {
	seed, certificate, mongoTLS, err := cfg.validate(time.Now())
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrUnsafeConfiguration
	}
	client, err := mongo.Connect(options.Client().ApplyURI(cfg.MongoURI).SetTLSConfig(mongoTLS).SetServerSelectionTimeout(3 * time.Second).SetConnectTimeout(3 * time.Second))
	if err != nil {
		return nil, ErrServiceUnavailable
	}
	failed := true
	var adminClient, lifecycleClient *mongo.Client
	defer func() {
		if failed {
			if lifecycleClient != nil {
				_ = lifecycleClient.Disconnect(context.Background())
			}
			if adminClient != nil {
				_ = adminClient.Disconnect(context.Background())
			}
			_ = client.Disconnect(context.Background())
		}
	}()
	if err := verifyConfiguredRuntimeRole(ctx, client, cfg); err != nil {
		return nil, err
	}
	if err := serviceReady(ctx, client); err != nil {
		return nil, ErrServiceUnavailable
	}
	issuer, err := issuance.NewStagingIssuer(ctx, client)
	if err != nil {
		return nil, ErrServiceUnavailable
	}
	if cfg.AdminInventoryAccessHistory {
		if err := issuer.EnableStagingAccessHistory(); err != nil {
			return nil, ErrUnsafeConfiguration
		}
	}
	_, err = client.Database(serviceDatabase).Collection("staging_cka_tokens").Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().SetName("token_expiry_ttl").SetExpireAfterSeconds(0)})
	if err != nil {
		return nil, ErrServiceUnavailable
	}
	invitation, err := websession.ParseRegistrationInvite(cfg.RegistrationInviteSHA256)
	if err != nil {
		return nil, ErrUnsafeConfiguration
	}
	h, err := websession.NewStagingServiceHandlerWithRegisteredOrigins(ctx, issuer, seed, cfg.Consumers, cfg.RegisteredOrigins, invitation)
	if err != nil {
		return nil, ErrUnsafeConfiguration
	}
	var inventoryHandler, chroniclesHandler http.Handler
	if cfg.AdminInventoryMongoURI != "" {
		adminClient, err = mongo.Connect(options.Client().ApplyURI(cfg.AdminInventoryMongoURI).SetTLSConfig(mongoTLS).SetServerSelectionTimeout(3 * time.Second).SetConnectTimeout(3 * time.Second))
		if err != nil {
			return nil, ErrServiceUnavailable
		}
		if err = verifyConfiguredInventoryRole(ctx, adminClient, cfg); err != nil {
			return nil, err
		}
		reader, err := issuance.NewStagingAdminInventoryReader(adminClient, cfg.AdminInventoryRecentAccess, cfg.AdminInventoryAccessHistory)
		if err != nil {
			return nil, ErrUnsafeConfiguration
		}
		inventoryHandler, err = h.NewStagingAdminObservatoryHandler(reader)
		if err != nil {
			return nil, ErrUnsafeConfiguration
		}
		if cfg.Consumers[issuance.Chronicles] != "" {
			chroniclesHandler, err = h.NewStagingAdminChroniclesHandler(reader)
			if err != nil {
				return nil, ErrUnsafeConfiguration
			}
		}
	}
	var lifecycleHandler http.Handler
	if cfg.AdminLifecycleEnabled {
		lifecycleClient, err = mongo.Connect(options.Client().ApplyURI(cfg.AdminLifecycleMongoURI).SetTLSConfig(mongoTLS).SetServerSelectionTimeout(3 * time.Second).SetConnectTimeout(3 * time.Second))
		if err != nil {
			return nil, ErrServiceUnavailable
		}
		if err = nativeLifecycleWriterReady(ctx, lifecycleClient); err != nil {
			return nil, err
		}
		lifecycleHandler, err = h.NewStagingAdminLifecycleHandler(ctx, lifecycleClient)
		if err != nil {
			return nil, ErrUnsafeConfiguration
		}
	}
	var aliases *adminAliasHandler
	if cfg.AdminAliasCredential != "" {
		aliases, err = newAdminAliasHandler(cfg.AdminAliasCredential,
			adminAliasesFromMongo(client.Database(serviceDatabase).Collection("pending_accounts")))
		if err != nil {
			return nil, ErrUnsafeConfiguration
		}
	}
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if inventoryHandler != nil && (r.URL.Path == "/admin" || r.URL.Path == "/assets/admin.css" || r.URL.Path == "/assets/admin.js") {
			websession.StagingAdminPage(w, r)
			return
		}
		if r.URL.Path == websession.AdminInventoryPath && inventoryHandler != nil {
			inventoryHandler.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == websession.AdminChroniclesPath && chroniclesHandler != nil {
			chroniclesHandler.ServeHTTP(w, r)
			return
		}
		if lifecycleHandler != nil && (r.URL.Path == websession.AdminLifecyclePreparePath || r.URL.Path == websession.AdminLifecycleExecutePath) {
			lifecycleHandler.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == AdminAliasesPath && aliases != nil {
			aliases.ServeHTTP(w, r)
			return
		}
		if r.URL.Path != "/livez" && r.URL.Path != "/readyz" && r.URL.Path != "/api/identity/release" {
			h.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.TLS == nil || r.Host != serviceHost {
			http.Error(w, "staging TLS host required", 403)
			return
		}
		if r.Method != "GET" {
			w.Header().Set("Allow", "GET")
			http.Error(w, "method denied", 405)
			return
		}
		if r.URL.Path == "/api/identity/release" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"service": "shadowops-identity", "environment": "staging", "source_sha": BuildSHA})
			return
		}
		if r.URL.Path == "/readyz" {
			probe, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			defer cancel()
			if serviceReady(probe, client) != nil || (lifecycleClient != nil && nativeLifecycleWriterReady(probe, lifecycleClient) != nil) {
				http.Error(w, "identity unavailable", 503)
				return
			}
		}
		w.WriteHeader(200)
		_, _ = io.WriteString(w, "ok\n")
	})
	server := &http.Server{Addr: ServiceAddress, Handler: mux, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10}
	failed = false
	return &RunningService{Server: server, Client: client, AdminClient: adminClient, LifecycleClient: lifecycleClient, Certificate: certificate}, nil
}

func replicaReady(ctx context.Context, client *mongo.Client) error {
	if err := client.Ping(ctx, readpref.Primary()); err != nil {
		return ErrServiceUnavailable
	}
	var hello struct {
		SetName string `bson:"setName"`
		Primary bool   `bson:"isWritablePrimary"`
	}
	if client.Database("admin").RunCommand(ctx, bson.D{{Key: "hello", Value: 1}}).Decode(&hello) != nil || hello.SetName == "" || !hello.Primary {
		return ErrServiceUnavailable
	}
	return nil
}

func serviceReady(ctx context.Context, client *mongo.Client) error {
	if err := replicaReady(ctx, client); err != nil {
		return err
	}
	// A missing fixed non-user key is expected, but read permission is not.
	err := client.Database(serviceDatabase).Collection("pending_accounts").FindOne(ctx, bson.D{{Key: "_id", Value: "__identity_readiness__"}}, options.FindOne().SetProjection(bson.D{{Key: "_id", Value: 1}})).Err()
	if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
		return ErrServiceUnavailable
	}
	return nil
}

// Staging can explicitly use built-in readWrite limited to the Identity
// staging database. Other roles, databases and cluster privileges are rejected.
func verifyConfiguredRuntimeRole(ctx context.Context, client *mongo.Client, cfg ServiceConfig) error {
	if cfg.MongoPrivilegeMode == "database-scoped" {
		return verifyDatabaseScopedReadWrite(ctx, client)
	}
	return verifyRuntimeRole(ctx, client, cfg.AdminInventoryAccessHistory)
}
func verifyConfiguredInventoryRole(ctx context.Context, client *mongo.Client, cfg ServiceConfig) error {
	if cfg.MongoPrivilegeMode == "database-scoped" {
		return verifyDatabaseScopedReadWrite(ctx, client)
	}
	return verifyAdminInventoryRole(ctx, client, cfg.AdminInventoryRecentAccess, cfg.AdminInventoryAccessHistory)
}
func verifyDatabaseScopedReadWrite(ctx context.Context, client *mongo.Client) error {
	var status struct {
		Auth struct {
			Users []bson.M `bson:"authenticatedUsers"`
			Roles []struct {
				Role string `bson:"role"`
				DB   string `bson:"db"`
			} `bson:"authenticatedUserRoles"`
			Privileges []struct {
				Resource struct {
					DB      string `bson:"db"`
					Any     bool   `bson:"anyResource"`
					Cluster bool   `bson:"cluster"`
				} `bson:"resource"`
			} `bson:"authenticatedUserPrivileges"`
		} `bson:"authInfo"`
	}
	if client.Database("admin").RunCommand(ctx, bson.D{{Key: "connectionStatus", Value: 1}, {Key: "showPrivileges", Value: true}}).Decode(&status) != nil {
		return ErrServiceUnavailable
	}
	if len(status.Auth.Users) != 1 || len(status.Auth.Roles) != 1 || status.Auth.Roles[0].Role != "readWrite" || status.Auth.Roles[0].DB != serviceDatabase || len(status.Auth.Privileges) == 0 {
		return ErrUnsafeConfiguration
	}
	for _, privilege := range status.Auth.Privileges {
		if privilege.Resource.Any || privilege.Resource.Cluster || privilege.Resource.DB != serviceDatabase {
			return ErrUnsafeConfiguration
		}
	}
	return nil
}

func verifyRuntimeRole(ctx context.Context, client *mongo.Client, accessHistory bool) error {
	required := map[string]map[string]bool{
		"pending_accounts":   {"find": false, "insert": false, "update": false, "createIndex": false, "listIndexes": false},
		"sessions":           {"find": false, "insert": false, "update": false, "remove": false, "createIndex": false, "listIndexes": false},
		"staging_cka_tokens": {"find": false, "insert": false, "update": false, "createIndex": false, "listIndexes": false},
	}
	if accessHistory {
		required["staging_application_access_history"] = map[string]bool{"insert": false, "update": false}
	}
	return verifyMongoPrivileges(ctx, client, required)
}

func verifyAdminInventoryRole(ctx context.Context, client *mongo.Client, recentAccess, accessHistory bool) error {
	required := map[string]map[string]bool{
		"pending_accounts":      {"find": false, "update": false},
		"sessions":              {"find": false, "update": false},
		"admin_inventory_audit": {"insert": false},
	}
	if recentAccess {
		required["staging_admin_recent_access"] = map[string]bool{"find": false}
	}
	if accessHistory {
		required["staging_application_access_history"] = map[string]bool{"find": false}
	}
	return verifyMongoPrivileges(ctx, client, required)
}

// Native management has a separate exact writer. In particular it cannot
// read credentials, create accounts, mutate audit history or create indexes.
func nativeLifecycleWriterReady(ctx context.Context, client *mongo.Client) error {
	if err := verifyMongoPrivileges(ctx, client, map[string]map[string]bool{
		"pending_accounts":            {"update": false},
		"sessions":                    {"update": false, "remove": false},
		"staging_cka_tokens":          {"update": false},
		"admin_native_stepup_journal": {"insert": false, "listIndexes": false},
	}); err != nil {
		return err
	}
	if err := replicaReady(ctx, client); err != nil {
		return err
	}
	if err := revocation.VerifyStagingNativeStepUpJournal(ctx, client.Database(serviceDatabase).Collection("admin_native_stepup_journal")); err != nil {
		return ErrUnsafeConfiguration
	}
	return nil
}

func verifyMongoPrivileges(ctx context.Context, client *mongo.Client, required map[string]map[string]bool) error {
	var status struct {
		Auth struct {
			Users      []bson.M `bson:"authenticatedUsers"`
			Privileges []struct {
				Resource struct {
					DB         string `bson:"db"`
					Collection string `bson:"collection"`
					Any        bool   `bson:"anyResource"`
					Cluster    bool   `bson:"cluster"`
				} `bson:"resource"`
				Actions []string `bson:"actions"`
			} `bson:"authenticatedUserPrivileges"`
		} `bson:"authInfo"`
	}
	if client.Database("admin").RunCommand(ctx, bson.D{{Key: "connectionStatus", Value: 1}, {Key: "showPrivileges", Value: true}}).Decode(&status) != nil {
		return ErrServiceUnavailable
	}
	if len(status.Auth.Users) != 1 || len(status.Auth.Privileges) == 0 {
		return ErrUnsafeConfiguration
	}
	for _, p := range status.Auth.Privileges {
		if p.Resource.Any || p.Resource.Cluster || p.Resource.DB != serviceDatabase {
			return ErrUnsafeConfiguration
		}
		actions, known := required[p.Resource.Collection]
		if !known {
			return ErrUnsafeConfiguration
		}
		for _, a := range p.Actions {
			if _, allowed := actions[a]; !allowed {
				return ErrUnsafeConfiguration
			}
			actions[a] = true
		}
	}
	for _, actions := range required {
		for _, present := range actions {
			if !present {
				return ErrUnsafeConfiguration
			}
		}
	}
	return nil
}
