package production

// Only a GitHub ephemeral runner, a synthetic production bundle and a private
// loopback TLS Mongo fixture. No production service or real user is contacted.
import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

type capacityResult struct {
	latency [3]time.Duration
	failed  string
}

func capacityCycle(client *http.Client, endpoint, username string) capacityResult {
	var result capacityResult
	body, _ := json.Marshal(map[string]string{"username": username, "password": "synthetic capacity CI only! private password"})
	call := func(path, origin string, payload []byte, cookie *http.Cookie) (*http.Response, []byte, time.Duration, bool) {
		req, err := http.NewRequest(http.MethodPost, endpoint+path, bytes.NewReader(payload))
		if err != nil {
			return nil, nil, 0, false
		}
		req.Host = Host
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, time.Since(start), false
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 8193))
		return resp, data, time.Since(start), err == nil && len(data) <= 8192
	}
	response, _, elapsed, ok := call(browserLoginPath, productionIssuer, body, nil)
	result.latency[0] = elapsed
	if !ok || response.StatusCode != 204 || len(response.Cookies()) != 1 {
		result.failed = "login"
		return result
	}
	cookie := response.Cookies()[0]
	if cookie.Name != ProductionCookieName || !cookie.Secure || !cookie.HttpOnly {
		result.failed = "cookie"
		return result
	}
	response, data, elapsed, ok := call(browserTokenPath, Origin, []byte("{}"), cookie)
	result.latency[1] = elapsed
	var token struct{ Token string `json:"token"` }
	if !ok || response.StatusCode != 200 || json.Unmarshal(data, &token) != nil || len(token.Token) < 50 {
		result.failed = "token-exchange"
		return result
	}
	response, _, elapsed, ok = call(browserLogoutPath, productionIssuer, []byte("{}"), cookie)
	result.latency[2] = elapsed
	if !ok || response.StatusCode != 204 || len(response.Cookies()) != 1 || response.Cookies()[0].MaxAge != -1 {
		result.failed = "logout"
		return result
	}
	response, _, _, ok = call(browserTokenPath, Origin, []byte("{}"), cookie)
	if !ok || response.StatusCode != 401 {
		result.failed = "revoked-session"
	}
	return result
}

func capacityCgroup(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile("/sys/fs/cgroup/" + name)
	if err != nil {
		t.Fatalf("capacity fixture cgroup unavailable: %s", name)
	}
	return strings.TrimSpace(string(raw))
}

func TestDisposableProductionCapacity(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("CI") != "true" ||
		os.Getenv("IDENTITY_PRODUCTION_MONGO_LIVE_CI") != "1" || os.Getenv("IDENTITY_PRODUCTION_BOUNDED_CI") != "1" {
		t.Skip("explicit disposable resource rehearsal not enabled")
	}
	phase := os.Getenv("IDENTITY_PRODUCTION_CAPACITY_PHASE")
	if phase != "baseline" && phase != "contended" && phase != "shared_pilot" {
		t.Fatal("invalid capacity fixture phase")
	}
	expectedCPU := "60000 100000"
	if phase == "shared_pilot" {
		expectedCPU = "20000 100000"
	}
	if runtime.GOARCH != "arm64" || runtime.NumCPU() != 1 || runtime.GOMAXPROCS(0) != 1 ||
		capacityCgroup(t, "memory.max") != "536870912" || capacityCgroup(t, "cpu.max") != expectedCPU {
		t.Fatal("capacity fixture must have native ARM64, one CPU, exact phase quota and 512MiB memory")
	}
	pw, caFile := os.Getenv("IDENTITY_PRODUCTION_TEST_RUNTIME_PASSWORD"), os.Getenv("IDENTITY_PRODUCTION_TEST_CA_FILE")
	if len(pw) < 24 || !strings.HasPrefix(caFile, "/tmp/identity-prod-mongo-ci-") {
		t.Fatal("invalid disposable fixture material")
	}
	mongoCA, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal("disposable Mongo CA unavailable")
	}
	cfg := fixture(t)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(cfg.MongoCA)) {
		t.Fatal("disposable origin CA unavailable")
	}
	cfg.MongoURI = "mongodb://" + url.UserPassword("identity_prod_runtime", pw).String() +
		"@127.0.0.1:27029/" + Database + "?tls=true&authSource=" + Database + "&replicaSet=identity-prod-ci-rs"
	cfg.MongoCA = string(mongoCA)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	startup := time.Now()
	service, err := NewProductionService(ctx, cfg)
	if err != nil || service == nil {
		t.Fatal("disposable production runtime failed startup")
	}
	t.Logf("CAPACITY_SERVICE_STARTUP phase=%s elapsed_ms=%d", phase, time.Since(startup).Milliseconds())
	defer service.Client.Disconnect(context.Background())
	users := []string{"ci_capacity_" + phase + "_a", "ci_capacity_" + phase + "_b"}
	for _, user := range users {
		if service.ProvisionNativeAccount(ctx, user, "synthetic capacity CI only! private password") != nil {
			t.Fatal("disposable account setup failed")
		}
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("disposable loopback listener failed")
	}
	endpoint := "https://" + listener.Addr().String()
	go func() { _ = service.Server.Serve(tls.NewListener(listener, service.Server.TLSConfig)) }()
	defer service.Server.Close()
	transport := &http.Transport{TLSClientConfig: &tls.Config{ServerName: Host, RootCAs: roots, MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// Eight logins total (four waves of two) respect the actual IP and KDF
	// limits. The per-phase sample is a small functional latency rehearsal,
	// not a statistically representative load test or an A1 capacity proof.
	results := make([]capacityResult, 0, 8)
	for i := 0; i < 4; i++ {
		ch := make(chan capacityResult, 2)
		for _, user := range users {
			go func(alias string) { ch <- capacityCycle(client, endpoint, alias) }(user)
		}
		results = append(results, <-ch, <-ch)
	}
	errors := 0
	for _, r := range results {
		if r.failed != "" {
			errors++
			t.Logf("CAPACITY_CYCLE_FAILED phase=%s step=%s", phase, r.failed)
		}
	}
	t.Logf("CAPACITY_RESULT phase=%s cycles=%d errors=%d", phase, len(results), errors)
	for i, operation := range []string{"login", "token-exchange", "logout"} {
		var samples []int64
		for _, r := range results {
			if r.failed == "" {
				samples = append(samples, r.latency[i].Milliseconds())
			}
		}
		if len(samples) == 0 {
			continue
		}
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		p50, p95 := samples[(len(samples)*50+99)/100-1], samples[(len(samples)*95+99)/100-1]
		t.Logf("CAPACITY_LATENCY phase=%s operation=%s samples=%d p50_ms=%d p95_ms=%d max_ms=%d",
			phase, operation, len(samples), p50, p95, samples[len(samples)-1])
		if phase == "shared_pilot" {
			// A conservative review threshold, not a production SLO.
			limit := int64(1000)
			if operation == "login" {
				limit = 2000
			}
			if samples[len(samples)-1] > limit {
				t.Errorf("shared pilot latency review threshold exceeded: %s", operation)
			}
		}
	}
	for _, name := range []string{"memory.peak", "cpu.stat"} {
		raw, err := os.ReadFile("/sys/fs/cgroup/" + name)
		if err == nil {
			// Kernel-generated numeric resource counters, no environment.
			t.Logf("CAPACITY_CGROUP phase=%s metric=%s %s", phase, name, strings.Join(strings.Fields(string(raw)), " "))
		}
	}
	if errors != 0 {
		t.Fatalf("resource-constrained browser cycles failed: %d", errors)
	}
}
