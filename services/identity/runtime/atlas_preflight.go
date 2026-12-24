package runtime

import (
	"context"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"time"
)

// PreflightStagingConnections checks both users and a writable replica without
// creating indexes, accounts or sessions. Final-network and backup validation
// remain separate prerequisites.
func PreflightStagingConnections(ctx context.Context, cfg ServiceConfig) error {
	if ctx == nil || ctx.Err() != nil || cfg.AdminInventoryMongoURI == "" {
		return ErrUnsafeConfiguration
	}
	seed, _, tlsConfig, err := cfg.validate(time.Now())
	if err != nil {
		return err
	}
	defer clear(seed)
	connect := func(uri string) (*mongo.Client, error) {
		return mongo.Connect(options.Client().ApplyURI(uri).SetTLSConfig(tlsConfig).SetServerSelectionTimeout(3 * time.Second).SetConnectTimeout(3 * time.Second))
	}
	app, err := connect(cfg.MongoURI)
	if err != nil {
		return ErrServiceUnavailable
	}
	defer app.Disconnect(context.Background())
	if err := verifyConfiguredRuntimeRole(ctx, app, cfg); err != nil {
		return err
	}
	if err := serviceReady(ctx, app); err != nil {
		return err
	}
	inventory, err := connect(cfg.AdminInventoryMongoURI)
	if err != nil {
		return ErrServiceUnavailable
	}
	defer inventory.Disconnect(context.Background())
	if err := verifyConfiguredInventoryRole(ctx, inventory, cfg); err != nil {
		return err
	}
	// A separately staged writer URI may be preflighted while its route flag
	// remains disabled. No mutation or schema creation occurs.
	if cfg.AdminLifecycleMongoURI != "" {
		writer, err := connect(cfg.AdminLifecycleMongoURI)
		if err != nil {
			return ErrServiceUnavailable
		}
		defer writer.Disconnect(context.Background())
		return nativeLifecycleWriterReady(ctx, writer)
	}
	return nil
}
