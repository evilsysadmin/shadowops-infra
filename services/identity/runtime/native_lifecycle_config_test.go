package runtime

import (
	"testing"
	"time"
)

func TestNativeLifecycleOptInRequiresIndependentExactTLSWriter(t *testing.T) {
	cfg := syntheticServiceConfig(t)
	cfg.AdminInventoryMongoURI = "mongodb://inventory:synthetic@127.0.0.1:27019/shadowops_identity_staging?tls=true"
	writer := "mongodb://stepup:fixture-writer-only@127.0.0.1:27019/shadowops_identity_staging?tls=true"
	for _, enabled := range []bool{false, true} {
		c := cfg
		c.AdminLifecycleEnabled = enabled
		c.AdminLifecycleMongoURI = writer
		if _, _, _, err := c.validate(time.Now()); err != nil {
			t.Fatal("valid isolated writer refused")
		}
	}
	for name, modify := range map[string]func(*ServiceConfig){
		"missing writer": func(c *ServiceConfig) {
			c.AdminLifecycleMongoURI = ""
		},
		"missing inventory": func(c *ServiceConfig) {
			c.AdminInventoryMongoURI = ""
		},
		"broad staging database role": func(c *ServiceConfig) {
			c.MongoPrivilegeMode = "database-scoped"
		},
		"shared credential": func(c *ServiceConfig) {
			c.AdminLifecycleMongoURI = "mongodb://stepup:synthetic@127.0.0.1:27019/shadowops_identity_staging?tls=true"
		},
		"runtime username": func(c *ServiceConfig) {
			c.AdminLifecycleMongoURI = c.MongoURI
		},
		"inventory username": func(c *ServiceConfig) {
			c.AdminLifecycleMongoURI = c.AdminInventoryMongoURI
		},
		"different cluster": func(c *ServiceConfig) {
			c.AdminLifecycleMongoURI = "mongodb://stepup:synthetic@other.example/shadowops_identity_staging?tls=true"
		},
		"different database": func(c *ServiceConfig) {
			c.AdminLifecycleMongoURI = "mongodb://stepup:synthetic@127.0.0.1:27019/shadowops_identity_production?tls=true"
		},
		"no explicit TLS": func(c *ServiceConfig) {
			c.AdminLifecycleMongoURI = "mongodb://stepup:synthetic@127.0.0.1:27019/shadowops_identity_staging"
		},
		"unsafe TLS override": func(c *ServiceConfig) {
			c.AdminLifecycleMongoURI = writer + "&tlsAllowInvalidCertificates=true"
		},
		"duplicate TLS option": func(c *ServiceConfig) {
			c.AdminLifecycleMongoURI = writer + "&TLS=false"
		},
		"other auth database": func(c *ServiceConfig) {
			c.AdminLifecycleMongoURI = writer + "&authSource=shadowops_identity_production"
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := cfg
			c.AdminLifecycleEnabled, c.AdminLifecycleMongoURI = true, writer
			modify(&c)
			if _, _, _, err := c.validate(time.Now()); err == nil {
				t.Fatal("unsafe lifecycle config accepted")
			}
		})
	}
}
