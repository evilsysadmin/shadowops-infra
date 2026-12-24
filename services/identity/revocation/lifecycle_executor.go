package revocation

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readconcern"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
	"go.mongodb.org/mongo-driver/v2/mongo/writeconcern"
)

const (
	lifecycleJournalCollection = "admin_native_lifecycle_journal"
	lifecyclePolicyCollection  = "admin_native_lifecycle_policy"
	lifecycleJournalIndex      = "staging_lifecycle_nonce_unique"
	lifecycleTokenCollection   = "staging_cka_tokens"
	lifecycleIssuer            = "https://id-staging.shadowops.dpdns.org"
)

// StagingNativeLifecycleExecutor is offline-only. No runtime, HTTP endpoint,
// policy enrollment or DDL is wired. The caller must independently verify
// the operator and pin trusted keys. Account CAS requires update, not find.
type StagingNativeLifecycleExecutor struct {
	client   *mongo.Client
	accounts *mongo.Collection
	sessions *mongo.Collection
	tokens   *mongo.Collection
	journal  *mongo.Collection
	policy   *mongo.Collection
	verifier *ApprovalVerifier

	afterRevocation func() error // test-only rollback injection
}

func NewStagingNativeLifecycleExecutor(ctx context.Context, client *mongo.Client, operator, security ed25519.PublicKey) (*StagingNativeLifecycleExecutor, error) {
	if ctx == nil || ctx.Err() != nil || client == nil {
		return nil, ErrApprovalDenied
	}
	verifier, err := NewApprovalVerifier(operator, security)
	if err != nil {
		return nil, ErrApprovalDenied
	}
	db := client.Database(StagingDatabase)
	journal := db.Collection(lifecycleJournalCollection)
	if err := verifyStagingJournalIndex(ctx, journal, lifecycleJournalIndex); err != nil {
		return nil, ErrApprovalStore
	}
	return &StagingNativeLifecycleExecutor{
		client: client, accounts: db.Collection("pending_accounts"), sessions: db.Collection("sessions"),
		tokens: db.Collection(lifecycleTokenCollection), journal: journal,
		policy: db.Collection(lifecyclePolicyCollection), verifier: verifier,
	}, nil
}

// Mongo equality can match array members; require exact scalar types as well.
func scalarLifecycleGuard(fields map[string]string) bson.E {
	checks := bson.A{}
	for field, kind := range fields {
		checks = append(checks, bson.D{{Key: "$eq", Value: bson.A{bson.D{{Key: "$type", Value: "$" + field}}, kind}}})
	}
	return bson.E{Key: "$expr", Value: bson.D{{Key: "$and", Value: checks}}}
}

func nativeLifecycleCAS(subject, role, state string, credential, session int64, alias any) bson.D {
	return bson.D{
		{Key: "_id", Value: subject}, {Key: "environment", Value: "staging"},
		{Key: "source", Value: nativeSource}, {Key: "role", Value: role},
		{Key: "alias_key", Value: alias}, {Key: "state", Value: state},
		{Key: "credentials_disabled", Value: state != activeState},
		{Key: "credential_version", Value: credential}, {Key: "session_version", Value: session},
		{Key: "credential_hash", Value: bson.D{{Key: "$ne", Value: ""}}},
		{Key: "recovery_digest", Value: bson.D{{Key: "$regex", Value: approvalSHA256.String()}}},
		scalarLifecycleGuard(map[string]string{
			"_id": "string", "environment": "string", "source": "string", "role": "string",
			"alias_key": "string", "state": "string", "credentials_disabled": "bool",
			"credential_version": "long", "session_version": "long", "credential_hash": "string", "recovery_digest": "string",
		}),
	}
}

// ApplyApprovedNativeLifecycle atomically fences the current action policy
// and actor, CAS-updates a native user, revokes sessions/tokens and records
// the nonce in the permanent audit. A failed operation commits no effects.
func (r *StagingNativeLifecycleExecutor) ApplyApprovedNativeLifecycle(ctx context.Context, signed SignedLifecycle) error {
	if r == nil || r.client == nil || r.accounts == nil || r.sessions == nil || r.tokens == nil ||
		r.journal == nil || r.policy == nil || r.verifier == nil || ctx == nil || ctx.Err() != nil {
		return ErrApprovalDenied
	}
	if err := r.verifier.verifyLifecycleSignature(signed, time.Now().UTC()); err != nil {
		return ErrApprovalDenied
	}
	a := signed.Approval
	next, eligible := lifecycleTransition(a.Action, a.ExpectedState)
	if !eligible {
		return ErrApprovalDenied
	}
	message, err := LifecycleApprovalMessage(a)
	if err != nil {
		return ErrApprovalDenied
	}
	hash := sha256.Sum256(message)
	opHash := sha256.Sum256(r.verifier.operator)
	secHash := sha256.Sum256(r.verifier.security)
	op := hex.EncodeToString(opHash[:])
	sec := hex.EncodeToString(secHash[:])
	ctx, cancel := context.WithDeadline(ctx, time.Unix(a.ExpiresAt, 0).UTC())
	defer cancel()

	sess, err := r.client.StartSession()
	if err != nil {
		return ErrApprovalStore
	}
	defer sess.EndSession(context.Background())
	txn := options.Transaction().SetReadConcern(readconcern.Snapshot()).
		SetReadPreference(readpref.Primary()).SetWriteConcern(writeconcern.Majority())
	_, err = sess.WithTransaction(ctx, func(tx context.Context) (any, error) {
		now := time.Now().UTC()
		if err := r.verifier.verifyLifecycleSignature(signed, now); err != nil {
			return nil, ErrApprovalDenied
		}
		signedAt := time.Unix(a.IssuedAt, 0).UTC()
		cutoff, expiresAfter := signedAt, signedAt
		if now.Before(cutoff) {
			cutoff = now
		}
		if now.After(expiresAfter) {
			expiresAfter = now
		}
		policy := bson.D{
			{Key: "_id", Value: "staging:" + string(a.Action)},
			{Key: "environment", Value: "staging"}, {Key: "action", Value: string(a.Action)},
			{Key: "state", Value: "active"}, {Key: "generation", Value: a.PolicyGeneration},
			{Key: "operator_key_sha256", Value: op}, {Key: "security_key_sha256", Value: sec},
			{Key: "not_before", Value: bson.D{{Key: "$lte", Value: cutoff}}},
			{Key: "not_after", Value: bson.D{{Key: "$gt", Value: expiresAfter}}},
			scalarLifecycleGuard(map[string]string{
				"environment": "string", "action": "string", "state": "string", "generation": "long",
				"operator_key_sha256": "string", "security_key_sha256": "string", "not_before": "date", "not_after": "date",
			}),
		}
		fenced, err := r.policy.UpdateOne(tx, policy, bson.D{{Key: "$inc", Value: bson.D{{Key: "use_fence", Value: int64(1)}}}})
		if err != nil {
			return nil, err
		}
		if fenced.ModifiedCount != 1 {
			return nil, ErrApprovalDenied
		}
		actor := nativeLifecycleCAS(a.Actor, "admin", activeState, a.ActorCredentialVersion,
			a.ActorSessionVersion, bson.D{{Key: "$regex", Value: lifecycleName.String()}})
		fenced, err = r.accounts.UpdateOne(tx, actor, bson.D{{Key: "$inc", Value: bson.D{{Key: "native_lifecycle_fence", Value: int64(1)}}}})
		if err != nil {
			return nil, err
		}
		if fenced.ModifiedCount != 1 {
			return nil, ErrApprovalDenied
		}
		target := nativeLifecycleCAS(a.Subject, "user", a.ExpectedState, a.ExpectedCredentialVersion, a.ExpectedSessionVersion, a.ExpectedName)
		inc := bson.D{{Key: "session_version", Value: int64(1)}}
		if next == retiredState {
			inc = append(inc, bson.E{Key: "credential_version", Value: int64(1)})
		}
		change := bson.D{
			{Key: "$set", Value: bson.D{{Key: "state", Value: next}, {Key: "credentials_disabled", Value: next != activeState}}},
			{Key: "$inc", Value: inc},
		}
		if next == retiredState {
			change = append(change, bson.E{Key: "$unset", Value: bson.D{{Key: "credential_hash", Value: ""}, {Key: "recovery_digest", Value: ""}}})
		}
		result, err := r.accounts.UpdateOne(tx, target, change)
		if err != nil {
			return nil, err
		}
		if result.ModifiedCount != 1 {
			return nil, ErrConflict
		}
		if _, err := r.sessions.DeleteMany(tx, bson.D{{Key: "environment", Value: "staging"}, {Key: "subject", Value: a.Subject}}); err != nil {
			return nil, err
		}
		if _, err := r.tokens.UpdateMany(tx, bson.D{
			{Key: "issuer", Value: lifecycleIssuer}, {Key: "subject", Value: a.Subject}, {Key: "active", Value: true},
		}, bson.D{{Key: "$set", Value: bson.D{{Key: "active", Value: false}}}}); err != nil {
			return nil, err
		}
		if r.afterRevocation != nil {
			if err := r.afterRevocation(); err != nil {
				return nil, err
			}
		}
		// Global deterministic ID blocks a nonce reused across actions.
		_, err = r.journal.InsertOne(tx, bson.D{
			{Key: "_id", Value: "staging:native-lifecycle:" + a.Nonce},
			{Key: "environment", Value: "staging"}, {Key: "action", Value: string(a.Action)},
			{Key: "nonce", Value: a.Nonce}, {Key: "actor", Value: a.Actor}, {Key: "subject", Value: a.Subject},
			{Key: "from_state", Value: a.ExpectedState}, {Key: "to_state", Value: next},
			{Key: "actor_credential_version", Value: a.ActorCredentialVersion}, {Key: "actor_session_version", Value: a.ActorSessionVersion},
			{Key: "expected_credential_version", Value: a.ExpectedCredentialVersion}, {Key: "expected_session_version", Value: a.ExpectedSessionVersion},
			{Key: "policy_generation", Value: a.PolicyGeneration}, {Key: "review_issue", Value: a.ReviewIssue},
			{Key: "evidence_sha256", Value: a.EvidenceSHA256}, {Key: "approval_sha256", Value: hex.EncodeToString(hash[:])},
			{Key: "operator_key_sha256", Value: op}, {Key: "security_key_sha256", Value: sec},
			{Key: "approved_at", Value: signedAt}, {Key: "executed_at", Value: now},
		})
		if err != nil {
			return nil, err
		}
		return nil, r.verifier.verifyLifecycleSignature(signed, time.Now().UTC())
	}, txn)
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrConflict) || mongo.IsDuplicateKeyError(err) {
		return ErrConflict
	}
	if errors.Is(err, ErrApprovalDenied) {
		return ErrApprovalDenied
	}
	return ErrApprovalStore
}

// NativeLifecycleCAS is a pure, exact scalar Mongo predicate, not an authorization.
func NativeLifecycleCAS(subject, role, state string, credential, session int64, alias any) bson.D {
	return nativeLifecycleCAS(subject, role, state, credential, session, alias)
}
