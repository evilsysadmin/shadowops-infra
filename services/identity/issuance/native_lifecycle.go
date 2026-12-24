package issuance

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/evilsysadmin/shadowops-infra/services/identity/password"
	"github.com/evilsysadmin/shadowops-infra/services/identity/revocation"
	"github.com/evilsysadmin/shadowops-infra/services/identity/session"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readconcern"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
	"go.mongodb.org/mongo-driver/v2/mongo/writeconcern"
)

const nativeStepUpJournal = "admin_native_stepup_journal"
const nativeStepUpTTL = 60 * time.Second

var ErrLifecycleConflict = errors.New("native lifecycle request no longer matches")
var stepUpNonce = regexp.MustCompile(`^[a-f0-9]{32}$`)

type NativeLifecyclePreview struct {
	Subject           string                       `json:"subject"`
	Name              string                       `json:"name"`
	State             string                       `json:"state"`
	CredentialVersion int64                        `json:"credentialVersion"`
	SessionVersion    int64                        `json:"sessionVersion"`
	Actions           []revocation.LifecycleAction `json:"actions"`
	Challenge         string                       `json:"challenge,omitempty"`
	ExpiresAt         string                       `json:"expiresAt,omitempty"`
}

type stepUpAccount struct {
	Subject           string `bson:"_id"`
	Name              string `bson:"alias_key"`
	State             string `bson:"state"`
	Role              string `bson:"role"`
	CredentialVersion int64  `bson:"credential_version"`
	SessionVersion    int64  `bson:"session_version"`
	Disabled          bool   `bson:"credentials_disabled"`
	Hash              string `bson:"credential_hash"`
}

type stepUpClaim struct {
	Action            revocation.LifecycleAction
	Actor             string
	ActorCredential   int64
	ActorSession      int64
	SessionBinding    string
	Subject           string
	Name              string
	State             string
	CredentialVersion int64
	SessionVersion    int64
	Nonce             string
	ExpiresAt         int64
}

// StagingNativeLifecycle uses the existing runtime credential reader for
// password/session verification, NOT the inventory principal, and a distinct
// narrow writer for mutation. No route or configuration is enabled here.
// The challenge key lives in process memory; restart invalidates challenges.
type StagingNativeLifecycle struct {
	reader *Issuer
	writer *mongo.Client
	key    [32]byte

	afterRevocation func() error // test-only rollback
}

func NewStagingNativeLifecycle(ctx context.Context, reader *Issuer, writer *mongo.Client) (*StagingNativeLifecycle, error) {
	if ctx == nil || ctx.Err() != nil || reader == nil || reader.client == nil || reader.accounts == nil ||
		reader.sessions == nil || writer == nil || reader.client == writer {
		return nil, ErrDenied
	}
	if err := revocation.VerifyStagingNativeStepUpJournal(ctx, writer.Database(stagingDatabase).Collection(nativeStepUpJournal)); err != nil {
		return nil, ErrStore
	}
	m := &StagingNativeLifecycle{reader: reader, writer: writer}
	if _, err := rand.Read(m.key[:]); err != nil {
		return nil, ErrStore
	}
	return m, nil
}

func (m *StagingNativeLifecycle) mac(domain string, payload []byte) []byte {
	hash := hmac.New(sha256.New, m.key[:])
	_, _ = hash.Write([]byte("shadowops-native-stepup-v1:staging:" + domain + ":"))
	_, _ = hash.Write(payload)
	return hash.Sum(nil)
}

func (m *StagingNativeLifecycle) encode(claim stepUpClaim) string {
	data, _ := json.Marshal(claim)
	return base64.RawURLEncoding.EncodeToString(data) + "." + base64.RawURLEncoding.EncodeToString(m.mac("challenge", data))
}

func (m *StagingNativeLifecycle) decode(raw string, digest [32]byte, now time.Time) (stepUpClaim, bool) {
	var claim stepUpClaim
	if len(raw) > 2048 {
		return claim, false
	}
	body, signature, ok := strings.Cut(raw, ".")
	data, err1 := base64.RawURLEncoding.Strict().DecodeString(body)
	mac, err2 := base64.RawURLEncoding.Strict().DecodeString(signature)
	if !ok || err1 != nil || err2 != nil || !hmac.Equal(mac, m.mac("challenge", data)) || json.Unmarshal(data, &claim) != nil ||
		!hmac.Equal([]byte(claim.SessionBinding), []byte(hex.EncodeToString(m.mac("session", digest[:])))) ||
		claim.ExpiresAt <= now.Unix() || claim.ExpiresAt > now.Add(nativeStepUpTTL).Unix() ||
		!stepUpNonce.MatchString(claim.Nonce) || !uuidV4.MatchString(claim.Actor) || !uuidV4.MatchString(claim.Subject) ||
		claim.Actor == claim.Subject || !nativeName.MatchString(claim.Name) || !validStepUpVersion(claim.ActorCredential) ||
		!validStepUpVersion(claim.ActorSession) || !validStepUpVersion(claim.CredentialVersion) || !validStepUpVersion(claim.SessionVersion) {
		return stepUpClaim{}, false
	}
	if _, ok := stepUpTransition(claim.Action, claim.State); !ok {
		return stepUpClaim{}, false
	}
	return claim, true
}

// The owner-approved browser policy allows direct retirement of an ACTIVE
// ordinary account: revocation and credential erasure commit together. The
// independent offline dual-signed policy retains its prior suspension guard.
func stepUpTransition(action revocation.LifecycleAction, state string) (string, bool) {
	if action == revocation.LifecycleRetire && (state == "active" || state == "admin-suspended") {
		return "admin-retired", true
	}
	return revocation.NativeLifecycleTransition(action, state)
}

func validStepUpVersion(v int64) bool { return v > 0 && v < math.MaxInt64 }

// Mongo scalar equality otherwise also matches array elements. Advisory reads
// must reject malformed accounts just as the authoritative writer CAS does.
func stepUpScalarGuard(fields map[string]string) bson.E {
	checks := bson.A{}
	for field, kind := range fields {
		checks = append(checks, bson.D{{Key: "$eq", Value: bson.A{bson.D{{Key: "$type", Value: "$" + field}}, kind}}})
	}
	return bson.E{Key: "$expr", Value: bson.D{{Key: "$and", Value: checks}}}
}

func stepUpNativeGuard() bson.E {
	return stepUpScalarGuard(map[string]string{
		"_id": "string", "environment": "string", "source": "string", "role": "string", "alias_key": "string",
		"state": "string", "credentials_disabled": "bool", "credential_version": "long", "session_version": "long",
	})
}

func (m *StagingNativeLifecycle) liveAdmin(ctx context.Context, handle string, includeHash bool) (session.Record, stepUpAccount, error) {
	var a stepUpAccount
	if m == nil || m.reader == nil || ctx == nil || ctx.Err() != nil {
		return session.Record{}, a, ErrDenied
	}
	digest, ok := stagingHandleDigest(handle)
	if !ok {
		return session.Record{}, a, ErrDenied
	}
	rec, exists, err := m.reader.sessions.Get(ctx, "staging", digest)
	now := time.Now().UTC()
	if err != nil {
		return session.Record{}, a, ErrStore
	}
	if !exists || rec.Digest != digest || rec.Environment != "staging" || !uuidV4.MatchString(rec.Subject) ||
		rec.SessionVersion < 1 || rec.SessionVersion == math.MaxInt64 || !rec.IssuedAt.Before(rec.ExpiresAt) ||
		rec.IssuedAt.After(now.Add(30*time.Second)) || rec.ExpiresAt.Sub(rec.IssuedAt) > session.Lifetime || !now.Before(rec.ExpiresAt) {
		return session.Record{}, a, ErrDenied
	}
	projection := bson.D{
		{Key: "_id", Value: 1}, {Key: "alias_key", Value: 1}, {Key: "credential_version", Value: 1},
		{Key: "session_version", Value: 1}, {Key: "state", Value: 1}, {Key: "role", Value: 1}, {Key: "credentials_disabled", Value: 1},
	}
	if includeHash {
		projection = append(projection, bson.E{Key: "credential_hash", Value: 1})
	}
	err = m.reader.accounts.FindOne(ctx, bson.D{
		{Key: "_id", Value: rec.Subject}, {Key: "environment", Value: "staging"}, {Key: "source", Value: nativeSource},
		{Key: "state", Value: "active"}, {Key: "credentials_disabled", Value: false}, {Key: "role", Value: "admin"},
		{Key: "session_version", Value: rec.SessionVersion}, stepUpNativeGuard(),
	}, options.FindOne().SetProjection(projection)).Decode(&a)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return session.Record{}, stepUpAccount{}, ErrDenied
	}
	if err != nil {
		return session.Record{}, stepUpAccount{}, ErrStore
	}
	if a.Role != "admin" || a.State != "active" || a.Disabled || a.Subject != rec.Subject || a.SessionVersion != rec.SessionVersion ||
		a.CredentialVersion < 1 || a.CredentialVersion == math.MaxInt64 || !nativeName.MatchString(a.Name) {
		return session.Record{}, stepUpAccount{}, ErrDenied
	}
	return rec, a, nil
}

// Prepare is an authenticated advisory preview; only Execute with fresh
// password confirmation and transactional actor/session/target CAS can write.
func (m *StagingNativeLifecycle) Prepare(ctx context.Context, handle, subject string, action revocation.LifecycleAction) (NativeLifecyclePreview, error) {
	rec, actor, err := m.liveAdmin(ctx, handle, false)
	if err != nil {
		return NativeLifecyclePreview{}, err
	}
	if !uuidV4.MatchString(subject) {
		return NativeLifecyclePreview{}, ErrLifecycleConflict
	}
	var target stepUpAccount
	err = m.reader.accounts.FindOne(ctx, bson.D{
		{Key: "_id", Value: subject}, {Key: "environment", Value: "staging"}, {Key: "source", Value: nativeSource}, stepUpNativeGuard(),
	}, options.FindOne().SetProjection(bson.D{
		{Key: "_id", Value: 1}, {Key: "alias_key", Value: 1}, {Key: "state", Value: 1}, {Key: "role", Value: 1},
		{Key: "credential_version", Value: 1}, {Key: "session_version", Value: 1}, {Key: "credentials_disabled", Value: 1},
	})).Decode(&target)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return NativeLifecyclePreview{}, ErrLifecycleConflict
	}
	if err != nil {
		return NativeLifecyclePreview{}, ErrStore
	}
	preview := NativeLifecyclePreview{
		Subject: target.Subject, Name: target.Name, State: target.State,
		CredentialVersion: target.CredentialVersion, SessionVersion: target.SessionVersion, Actions: []revocation.LifecycleAction{},
	}
	if target.Subject == actor.Subject || target.Role != "user" || !nativeName.MatchString(target.Name) ||
		target.CredentialVersion < 1 || target.CredentialVersion == math.MaxInt64 ||
		target.SessionVersion < 1 || target.SessionVersion == math.MaxInt64 ||
		target.Disabled != (target.State == "admin-suspended") {
		if action != "" {
			return NativeLifecyclePreview{}, ErrLifecycleConflict
		}
		return preview, nil
	}
	for _, candidate := range []revocation.LifecycleAction{revocation.LifecycleSuspend, revocation.LifecycleReactivate, revocation.LifecycleRevoke, revocation.LifecycleRetire} {
		if _, ok := stepUpTransition(candidate, target.State); ok {
			preview.Actions = append(preview.Actions, candidate)
		}
	}
	if action == "" {
		return preview, nil
	}
	if _, ok := stepUpTransition(action, target.State); !ok {
		return NativeLifecyclePreview{}, ErrLifecycleConflict
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return NativeLifecyclePreview{}, ErrStore
	}
	claim := stepUpClaim{
		Action: action, Actor: actor.Subject, ActorCredential: actor.CredentialVersion, ActorSession: actor.SessionVersion,
		SessionBinding: hex.EncodeToString(m.mac("session", rec.Digest[:])), Subject: subject, Name: target.Name, State: target.State,
		CredentialVersion: target.CredentialVersion, SessionVersion: target.SessionVersion,
		Nonce: hex.EncodeToString(nonce[:]), ExpiresAt: time.Now().UTC().Add(nativeStepUpTTL).Unix(),
	}
	preview.Challenge, preview.ExpiresAt = m.encode(claim), time.Unix(claim.ExpiresAt, 0).UTC().Format(time.RFC3339)
	return preview, nil
}

// Execute authorizes an ordinary native-staging command using the live
// admin's exact current password and original browser session. The expiry and
// nonce belong to the server-issued purpose-bound challenge. Role and incident
// workflows are entirely separate; this path cannot elevate an account.
func (m *StagingNativeLifecycle) Execute(ctx context.Context, handle, challenge, confirmation, candidate string) error {
	if m == nil || m.writer == nil || ctx == nil || ctx.Err() != nil || len(candidate) == 0 || len(candidate) > 4096 {
		return ErrDenied
	}
	digest, ok := stagingHandleDigest(handle)
	if !ok {
		return ErrDenied
	}
	claim, ok := m.decode(challenge, digest, time.Now().UTC())
	if !ok || confirmation != claim.Name || claim.Actor == claim.Subject {
		return ErrLifecycleConflict
	}
	rec, actor, err := m.liveAdmin(ctx, handle, true)
	if err != nil {
		return err
	}
	if actor.Subject != claim.Actor || actor.CredentialVersion != claim.ActorCredential || actor.SessionVersion != claim.ActorSession ||
		!password.Verify(candidate, actor.Hash) {
		return ErrDenied
	}
	next, eligible := stepUpTransition(claim.Action, claim.State)
	if !eligible {
		return ErrLifecycleConflict
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(claim.ExpiresAt, 0).UTC())
	defer cancel()
	db := m.writer.Database(stagingDatabase)
	sess, err := m.writer.StartSession()
	if err != nil {
		return ErrStore
	}
	defer sess.EndSession(context.Background())
	opts := options.Transaction().SetReadConcern(readconcern.Snapshot()).SetWriteConcern(writeconcern.Majority()).SetReadPreference(readpref.Primary())
	_, err = sess.WithTransaction(ctx, func(tx context.Context) (any, error) {
		now := time.Now().UTC()
		if _, ok := m.decode(challenge, digest, now); !ok || !now.Before(rec.ExpiresAt) {
			return nil, ErrLifecycleConflict
		}
		actorFilter := revocation.NativeLifecycleCAS(actor.Subject, "admin", "active", claim.ActorCredential, claim.ActorSession, actor.Name)
		// Match the exact verified hash as well as both versions: even a
		// concurrent password reset that failed to bump its version cannot pass.
		for index := range actorFilter {
			if actorFilter[index].Key == "credential_hash" {
				actorFilter[index].Value = actor.Hash
			}
		}
		accounts := db.Collection("pending_accounts")
		fenced, err := accounts.UpdateOne(tx, actorFilter, bson.D{{Key: "$inc", Value: bson.D{{Key: "native_stepup_fence", Value: int64(1)}}}})
		if err != nil {
			return nil, err
		}
		if fenced.ModifiedCount != 1 {
			return nil, ErrDenied
		}
		fenced, err = db.Collection("sessions").UpdateOne(tx, bson.D{
			{Key: "environment", Value: "staging"}, {Key: "digest", Value: hex.EncodeToString(digest[:])},
			{Key: "subject", Value: actor.Subject}, {Key: "session_version", Value: claim.ActorSession},
			{Key: "issued_at", Value: rec.IssuedAt}, {Key: "expires_at", Value: bson.D{{Key: "$eq", Value: rec.ExpiresAt}, {Key: "$gt", Value: now}}},
			stepUpScalarGuard(map[string]string{"environment": "string", "digest": "string", "subject": "string",
				"session_version": "long", "issued_at": "date", "expires_at": "date"}),
		}, bson.D{{Key: "$inc", Value: bson.D{{Key: "native_stepup_fence", Value: int64(1)}}}})
		if err != nil {
			return nil, err
		}
		if fenced.ModifiedCount != 1 {
			return nil, ErrDenied
		}
		target := revocation.NativeLifecycleCAS(claim.Subject, "user", claim.State, claim.CredentialVersion, claim.SessionVersion, claim.Name)
		inc := bson.D{{Key: "session_version", Value: int64(1)}}
		if next == "admin-retired" {
			inc = append(inc, bson.E{Key: "credential_version", Value: int64(1)})
		}
		change := bson.D{
			{Key: "$set", Value: bson.D{{Key: "state", Value: next}, {Key: "credentials_disabled", Value: next != "active"}}},
			{Key: "$inc", Value: inc},
		}
		if next == "admin-retired" {
			change = append(change, bson.E{Key: "$unset", Value: bson.D{{Key: "credential_hash", Value: ""}, {Key: "recovery_digest", Value: ""}}})
		}
		result, err := accounts.UpdateOne(tx, target, change)
		if err != nil {
			return nil, err
		}
		if result.ModifiedCount != 1 {
			return nil, ErrLifecycleConflict
		}
		if _, err := db.Collection("sessions").DeleteMany(tx, bson.D{{Key: "environment", Value: "staging"}, {Key: "subject", Value: claim.Subject}}); err != nil {
			return nil, err
		}
		if _, err := db.Collection(appTokenCollection).UpdateMany(tx, bson.D{
			{Key: "issuer", Value: stagingIssuerURL}, {Key: "subject", Value: claim.Subject}, {Key: "active", Value: true},
		}, bson.D{{Key: "$set", Value: bson.D{{Key: "active", Value: false}}}}); err != nil {
			return nil, err
		}
		if m.afterRevocation != nil {
			if err := m.afterRevocation(); err != nil {
				return nil, err
			}
		}
		_, err = db.Collection(nativeStepUpJournal).InsertOne(tx, bson.D{
			{Key: "_id", Value: "staging:native-stepup:" + claim.Nonce}, {Key: "environment", Value: "staging"},
			{Key: "action", Value: string(claim.Action)}, {Key: "nonce", Value: claim.Nonce},
			{Key: "actor", Value: claim.Actor}, {Key: "subject", Value: claim.Subject},
			{Key: "from_state", Value: claim.State}, {Key: "to_state", Value: next},
			{Key: "actor_credential_version", Value: claim.ActorCredential}, {Key: "actor_session_version", Value: claim.ActorSession},
			{Key: "expected_credential_version", Value: claim.CredentialVersion}, {Key: "expected_session_version", Value: claim.SessionVersion},
			{Key: "authority", Value: "current-native-admin-password"}, {Key: "executed_at", Value: now},
		})
		if err != nil {
			return nil, err
		}
		if time.Now().UTC().Unix() >= claim.ExpiresAt {
			return nil, ErrLifecycleConflict
		}
		return nil, nil
	}, opts)
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrDenied) {
		return ErrDenied
	}
	if errors.Is(err, ErrLifecycleConflict) || mongo.IsDuplicateKeyError(err) {
		return ErrLifecycleConflict
	}
	return ErrStore
}
