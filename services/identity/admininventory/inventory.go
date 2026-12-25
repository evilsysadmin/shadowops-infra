// Package admininventory provides a read-only staging account inventory.
// It does not authenticate administrators and must not be exposed as a route
// until a trusted caller has independently authorized the requesting operator.
package admininventory

import (
	"context"
	"errors"
	"regexp"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

var ErrInvalid = errors.New("invalid staging inventory request")

// Display-only audiences reviewed in the staging Identity platform contract.
// This list never grants access or creates an application signer.
var accessApplications = []string{
	"chess-studio", "chronicles", "staradvs", "tactical", "football",
	"snooker", "bridgesquad", "pawn-action", "blackprotocol", "tactics",
	"universe-portal", "cka-simulator", "cyberradar",
}

func accessApplicationFilter() bson.A {
	values := make(bson.A, 0, len(accessApplications))
	for _, application := range accessApplications {
		values = append(values, application)
	}
	return values
}

var subjectPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// Account contains only administrative display fields; no authentication
// material or session handles are selected from MongoDB.
type Account struct {
	Subject             string              `json:"subject" bson:"_id"`
	Name                string              `json:"name" bson:"alias_key"`
	State               string              `json:"state" bson:"state"`
	CredentialsDisabled bool                `json:"credentialsDisabled" bson:"credentials_disabled"`
	CreatedAt           time.Time           `json:"createdAt" bson:"created_at"`
	CurrentSessions     int64               `json:"currentSessions" bson:"-"`
	SessionVersion      int64               `json:"-" bson:"session_version"`
	RecentApplications  []RecentApplication `json:"recentApplications,omitempty" bson:"-"`
	AccessHistory       []ApplicationAccess `json:"accessHistory,omitempty" bson:"-"`
}

// ApplicationAccess records token exchanges, not gameplay or current presence.
type ApplicationAccess struct {
	Application string    `json:"application" bson:"application"`
	FirstAt     time.Time `json:"firstAt" bson:"first_at"`
	LastAt      time.Time `json:"lastAt" bson:"last_at"`
}

// RecentApplication is a recent Identity token exchange, not proof of play.
type RecentApplication struct {
	Application string    `json:"application" bson:"application"`
	At          time.Time `json:"at" bson:"at"`
}

type Page struct {
	Accounts               []Account `json:"accounts"`
	RegisteredTotal        int64     `json:"registeredTotal"`
	RegisteredLast7Days    int64     `json:"registeredLast7Days"`
	Next                   string    `json:"next,omitempty"`
	RecentAccessAvailable  bool      `json:"recentAccessAvailable"`
	AccessHistoryAvailable bool      `json:"accessHistoryAvailable"`
	AccessHistoryApplications []string `json:"accessHistoryApplications,omitempty"`
}

type Inventory struct{ accounts, sessions, tokens, history *mongo.Collection }

// NewStaging accepts only the fixed staging database. Its Mongo principal must
// have find-only access to pending_accounts and sessions and be provisioned separately
// from the public Identity runtime.
func NewStaging(db *mongo.Database) (*Inventory, error) {
	if db == nil || db.Name() != "shadowops_identity_staging" {
		return nil, ErrInvalid
	}
	return &Inventory{accounts: db.Collection("pending_accounts"), sessions: db.Collection("sessions")}, nil
}

// NewStagingWithRecentAccess additionally reads short-lived token records.
func NewStagingWithRecentAccess(db *mongo.Database) (*Inventory, error) {
	inventory, err := NewStaging(db)
	if err != nil {
		return nil, err
	}
	inventory.tokens = db.Collection("staging_admin_recent_access")
	return inventory, nil
}

// WithAccessHistory binds the staging-only bounded summary collection.
func (i *Inventory) WithAccessHistory(db *mongo.Database) (*Inventory, error) {
	if i == nil || db == nil || db.Name() != "shadowops_identity_staging" {
		return nil, ErrInvalid
	}
	i.history = db.Collection("staging_application_access_history")
	return i, nil
}

// List returns at most 50 native accounts in stable subject order. The cursor
// is the last returned UUID; no name or secret is embedded in it. Legacy
// reservations are intentionally excluded and accounts are never matched by name.
func (i *Inventory) List(ctx context.Context, after string, limit int) (Page, error) {
	if i == nil || i.accounts == nil || i.sessions == nil || ctx == nil || ctx.Err() != nil || limit < 1 || limit > 50 || (after != "" && !subjectPattern.MatchString(after)) {
		return Page{}, ErrInvalid
	}
	filter := bson.D{{Key: "environment", Value: "staging"}, {Key: "source", Value: "shadowops-identity"}}
	total, err := i.accounts.CountDocuments(ctx, filter)
	if err != nil {
		return Page{}, err
	}
	recentFilter := append(append(bson.D{}, filter...), bson.E{Key: "created_at", Value: bson.D{{Key: "$gte", Value: time.Now().UTC().Add(-7 * 24 * time.Hour)}}})
	recent, err := i.accounts.CountDocuments(ctx, recentFilter)
	if err != nil {
		return Page{}, err
	}
	if after != "" {
		filter = append(filter, bson.E{Key: "_id", Value: bson.D{{Key: "$gt", Value: after}}})
	}
	opts := options.Find().SetProjection(bson.D{{Key: "_id", Value: 1}, {Key: "alias_key", Value: 1}, {Key: "state", Value: 1}, {Key: "credentials_disabled", Value: 1}, {Key: "created_at", Value: 1}, {Key: "session_version", Value: 1}}).SetSort(bson.D{{Key: "_id", Value: 1}}).SetLimit(int64(limit + 1))
	cursor, err := i.accounts.Find(ctx, filter, opts)
	if err != nil {
		return Page{}, err
	}
	defer cursor.Close(ctx)
	rows := make([]Account, 0, limit+1)
	for cursor.Next(ctx) {
		var row Account
		if err := cursor.Decode(&row); err != nil {
			return Page{}, err
		}
		if !subjectPattern.MatchString(row.Subject) || row.Name == "" || row.CreatedAt.IsZero() {
			return Page{}, ErrInvalid
		}
		rows = append(rows, row)
	}
	if err := cursor.Err(); err != nil {
		return Page{}, err
	}
	page := Page{Accounts: rows, RegisteredTotal: total, RegisteredLast7Days: recent, RecentAccessAvailable: i.tokens != nil, AccessHistoryAvailable: i.history != nil}
	if i.history != nil {
		page.AccessHistoryApplications = append([]string(nil), accessApplications...)
	}
	if len(rows) > limit {
		page.Accounts = rows[:limit]
		page.Next = rows[limit-1].Subject
	}
	// Count only unexpired records whose version still matches an eligible
	// account. Session rotation changes issued_at, so this is not login history.
	var pairs bson.A
	for _, account := range page.Accounts {
		if account.State == "active" && !account.CredentialsDisabled && account.SessionVersion > 0 {
			pairs = append(pairs, bson.D{{Key: "subject", Value: account.Subject}, {Key: "session_version", Value: account.SessionVersion}})
		}
	}
	if i.history != nil && len(page.Accounts) > 0 {
		ids := bson.A{}
		for _, account := range page.Accounts {
			ids = append(ids, account.Subject)
		}
		allowed := accessApplicationFilter()
		filter := bson.D{{Key: "environment", Value: "staging"}, {Key: "subject", Value: bson.D{{Key: "$in", Value: ids}}}, {Key: "application", Value: bson.D{{Key: "$in", Value: allowed}}}}
		cursor, err := i.history.Find(ctx, filter, options.Find().SetProjection(bson.D{{Key: "_id", Value: 0}, {Key: "subject", Value: 1}, {Key: "application", Value: 1}, {Key: "first_at", Value: 1}, {Key: "last_at", Value: 1}}).SetSort(bson.D{{Key: "subject", Value: 1}, {Key: "application", Value: 1}}).SetLimit(int64(len(page.Accounts)*len(accessApplications)+1)))
		if err != nil {
			return Page{}, err
		}
		defer cursor.Close(ctx)
		bySubject := make(map[string][]ApplicationAccess, len(page.Accounts))
		seen := make(map[string]bool)
		count := 0
		for cursor.Next(ctx) {
			var row struct {
				Subject     string    `bson:"subject"`
				Application string    `bson:"application"`
				FirstAt     time.Time `bson:"first_at"`
				LastAt      time.Time `bson:"last_at"`
			}
			if err := cursor.Decode(&row); err != nil {
				return Page{}, err
			}
			count++
			key := row.Subject + ":" + row.Application
			if count > len(page.Accounts)*len(accessApplications) || seen[key] || row.FirstAt.IsZero() || row.LastAt.Before(row.FirstAt) {
				return Page{}, ErrInvalid
			}
			seen[key] = true
			bySubject[row.Subject] = append(bySubject[row.Subject], ApplicationAccess{Application: row.Application, FirstAt: row.FirstAt, LastAt: row.LastAt})
		}
		if err := cursor.Err(); err != nil {
			return Page{}, err
		}
		for n := range page.Accounts {
			page.Accounts[n].AccessHistory = bySubject[page.Accounts[n].Subject]
		}
	}
	if len(pairs) == 0 {
		return page, nil
	}
	now := time.Now().UTC()
	pipeline := mongo.Pipeline{
		{{Key: "$match", Value: bson.D{{Key: "environment", Value: "staging"}, {Key: "$or", Value: pairs}, {Key: "expires_at", Value: bson.D{{Key: "$gt", Value: now}}}, {Key: "issued_at", Value: bson.D{{Key: "$lte", Value: now.Add(30 * time.Second)}}}, {Key: "$expr", Value: bson.D{{Key: "$and", Value: bson.A{bson.D{{Key: "$lt", Value: bson.A{"$issued_at", "$expires_at"}}}, bson.D{{Key: "$lte", Value: bson.A{bson.D{{Key: "$subtract", Value: bson.A{"$expires_at", "$issued_at"}}}, int64((24 * time.Hour) / time.Millisecond)}}}}}}}}}},
		{{Key: "$group", Value: bson.D{{Key: "_id", Value: "$subject"}, {Key: "count", Value: bson.D{{Key: "$sum", Value: 1}}}}}},
	}
	sessions, err := i.sessions.Aggregate(ctx, pipeline)
	if err != nil {
		return Page{}, err
	}
	defer sessions.Close(ctx)
	counts := make(map[string]int64, len(pairs))
	for sessions.Next(ctx) {
		var result struct {
			Subject string `bson:"_id"`
			Count   int64  `bson:"count"`
		}
		if err := sessions.Decode(&result); err != nil {
			return Page{}, err
		}
		counts[result.Subject] = result.Count
	}
	if err := sessions.Err(); err != nil {
		return Page{}, err
	}
	for index := range page.Accounts {
		page.Accounts[index].CurrentSessions = counts[page.Accounts[index].Subject]
	}
	if i.tokens != nil {
		apps := accessApplicationFilter()
		pipeline := mongo.Pipeline{
			{{Key: "$match", Value: bson.D{{Key: "issuer", Value: "https://id-staging.shadowops.dpdns.org"}, {Key: "$or", Value: pairs}, {Key: "audience", Value: bson.D{{Key: "$in", Value: apps}}}, {Key: "issued_at", Value: bson.D{{Key: "$gte", Value: now.Add(-2 * time.Minute)}, {Key: "$lte", Value: now.Add(30 * time.Second)}}}}}},
			{{Key: "$group", Value: bson.D{{Key: "_id", Value: bson.D{{Key: "subject", Value: "$subject"}, {Key: "application", Value: "$audience"}}}, {Key: "at", Value: bson.D{{Key: "$max", Value: "$issued_at"}}}}}},
			{{Key: "$sort", Value: bson.D{{Key: "at", Value: -1}, {Key: "_id.application", Value: 1}}}},
		}
		cursor, err := i.tokens.Aggregate(ctx, pipeline)
		if err != nil {
			return Page{}, err
		}
		defer cursor.Close(ctx)
		perAccount := make(map[string][]RecentApplication, len(page.Accounts))
		for cursor.Next(ctx) {
			var result struct {
				ID struct {
					Subject     string `bson:"subject"`
					Application string `bson:"application"`
				} `bson:"_id"`
				At time.Time `bson:"at"`
			}
			if err := cursor.Decode(&result); err != nil {
				return Page{}, err
			}
			perAccount[result.ID.Subject] = append(perAccount[result.ID.Subject], RecentApplication{Application: result.ID.Application, At: result.At})
		}
		if err := cursor.Err(); err != nil {
			return Page{}, err
		}
		for index := range page.Accounts {
			page.Accounts[index].RecentApplications = perAccount[page.Accounts[index].Subject]
		}
	}
	return page, nil
}
