# Chronicles deployment observability · local-only

This read-only collector polls three known GitHub Actions workflows: production
release train, API (staging/production), and Pages. It exposes bounded-cardinality
Prometheus gauges, deploy outcome/duration, last success, current runs, and
collector health. It **never triggers deployment** or needs OCI/Cloudflare secrets.

## Run on the mini-PC

From this directory:

```sh
docker compose up -d --build
curl -fsS http://127.0.0.1:9098/-/healthy
curl -fsS http://127.0.0.1:9098/api/v1/query?query=shadowops_exporter_up
```

Prometheus is **bound only to 127.0.0.1:9098**, and the exporter has no host port.
No inbound public connectivity or GitHub secrets are required: the repo is public
and the three 5-minute GitHub API polls use approximately 36 calls/hour (below
GitHub's usual unauthenticated 60/hour/IP limit). Other consumers of the same
public IP can exhaust that shared rate quota. For higher limits, set an optional
read-only fine-grained GitHub token as `GITHUB_TOKEN` in a file outside the
checkout and Docker build context, with permissions 0600 (never in GitHub
Actions logs or dashboards). Pass it via Compose's `--env-file`.
It needs Actions **read**, not write. Do not expose the exporter to the Internet.

In an existing native Grafana add a Prometheus data source at
`http://127.0.0.1:9098`. For containerized ShadowOps Grafana, use the reviewed
optional monitoring overlay below. Do not widen the host port binding.

Import `dashboard.json` into Grafana and choose that Prometheus data source.
Alerts are already defined as Prometheus rules; configure the intended
Alertmanager/Grafana notification routing separately.

## Upgrade existing local deployment

After pulling the merged changes, from this directory:

```sh
docker compose up -d --build exporter
docker compose exec -T prometheus promtool check rules /etc/prometheus/alerts.yml
docker compose kill -s HUP prometheus
```

Re-import the dashboard using its existing UID. The new instant panels show
today's Madrid trigger window and the last external canary separately. They
show no verified data when telemetry is stale, rather than displaying a
previous day's punctuality as current. The trigger gauge is absent before
08:15 Madrid or when the retained run history cannot establish coverage.
The new Prometheus rule uses existing polls, not a new GitHub API request.
If a separate Grafana-managed alert stack is in use, provision the matching
rule there instead of sending duplicate notifications from both systems.

## Interpretation and limits

- Manual read-only train dry-runs are marked in the workflow title and excluded.
  External scheduler canaries use `environment="canary"` and never update
  production outcome, run ID or last-success gauges. This is run-list evidence,
  not proof that the request originated from Cloudflare;

  older manual dry-runs before that marker cannot be distinguished from a real
  manual train using only run-list metadata. For strict historical proof, inspect
  the train job and its archived receipt in GitHub Actions.
- The train metric represents the release-train *workflow* result, including API,
  Pages, receipts and public audit when its promotion job actually ran (never
  equate an API-green child with train-green).
- `last_run_id` is a GitHub Actions ID, **not** the Chronicles source SHA.
- Pages manual `workflow_dispatch` runs have no target in the existing run
  title and are labelled `environment="unspecified"`, never incorrectly
  attributed to production. The production train itself reliably reports
  production status, including its Pages promotion.
- The train query is restricted to protected `main` and validates workflow and
  repository identity; topic-branch CI cannot crowd its history or produce
  a false green. The last-success timestamp comes from up to 100 recent workflow runs. A long
  history gap can mean *unknown* rather than a proven missing release.
- Github Actions data cannot prove the public game is live and functional;
  add separate HTTPS/game-journey synthetic probes for production SLIs.
- A failing GitHub poll keeps the last snapshot **but marks exporter_up=0**.
  Prometheus retention is 30 days or 1 GB, whichever limit is hit first.
- Healthz means the process responds, not that GitHub is healthy. Use
  `shadowops_exporter_up` for upstream health.
- Avoid forwarding deployment event bodies or credentials to public dashboards.

## Offline unit tests

```sh
python3 -m unittest discover -s tests -p test_chronicles_deploy_exporter.py -v
```

## Optional fleet release transport dashboard

Reuse the existing exporter and Prometheus scrape; no inbound endpoint or
GitHub Actions write credentials are added. On the mini-PC, set
`FLEET_OBSERVATION_ENABLED=true` and an Actions-read-only `GITHUB_TOKEN` for
`evilsysadmin/shadowops-infra` in the private external configuration file (mode 0600). Rebuild the exporter
and import `fleet-dashboard.json` into the existing Grafana data source.

The collector polls the trusted main fleet observation workflow every 15
minutes, only downloads a new exact run/attempt artifact, and never forwards
the API token to signed artifact storage. It includes completed failed runs
because they can carry valuable diagnostics. It does not dispatch observation runs. The existing read-only workflow now
refreshes reports after protected-main changes to the observer, release
catalog, evidence transport or fleet collector. Unrelated game/Infra pushes
do not trigger it. A read-only scheduled observation runs every six hours
(02:41, 08:41, 14:41 and 20:41 UTC), providing four refresh opportunities
per day within the 24-hour freshness window. GitHub schedules can be delayed
or dropped; use the existing **fleet release observation (read-only)** manual
trigger if needed. No deployment reconciler is triggered by this observer.

Counts are **gauges for the latest observation**, not cumulative counters or
a complete history of every deployment; do not apply rate() or increase().
Missing/old (>24h) or unavailable reports suppress per-project gauges rather
than showing stale zeroes; the collector and freshness gauges remain visible.
An upstream outage while fetching the report is distinct from an outage
observed inside a report. No claim is made about live deployment health.
The pull is disabled by default; the Chronicles collector is unchanged.

### Verify the local fleet dashboard

After the first trusted-main observation has completed (a failed observation
may still retain a diagnostic artifact), rebuild the exporter:

```sh
docker compose up -d --build exporter
docker compose exec -T exporter python -c 'import urllib.request; print(urllib.request.urlopen("http://127.0.0.1:9108/metrics", timeout=5).read().decode())' | grep '^shadowops_fleet_'
curl -fsSG http://127.0.0.1:9098/api/v1/query --data-urlencode 'query=shadowops_fleet_observation_fresh'
```

With fleet collection enabled and the initial pull complete, both
`shadowops_fleet_collector_up` and `shadowops_fleet_observation_fresh` should
equal 1. A blocked source can still appear in a valid report: this is
diagnostic data, not a publication receipt. Do not copy the local token into
the repository, the dashboard or a chat. If there are no new observer runs,
the report expires after 24 hours even if the collector is healthy.

## Connect the existing ShadowOps LGTM stack (optional)

For an existing running monitoring stack on the same host, use the
versioned `compose.monitoring.yaml` overlay. It joins **only Prometheus**
to the external `shadowops-monitoring_default` Docker network with a
stable DNS alias `fleet-prometheus`. The exporter keeps its original
private network, the existing Prometheus volume is reused, and the host
port remains bound to 127.0.0.1:9098. The baseline Compose is unchanged.

From the same directory and with the same Compose project name as the
existing deployment:

```sh
docker network inspect shadowops-monitoring_default >/dev/null
docker-compose --env-file "$HOME/.config/shadowops/fleet-exporter/config.env" \
  -f compose.yaml -f compose.monitoring.yaml up -d --no-deps prometheus
```

Use `docker compose` instead if using the CLI plugin. If the monitoring
network has a different name, set `SHADOWOPS_MONITORING_NETWORK` in the
external env file. Do not create a replacement network if the expected
monitoring network is missing. This overlay assumes the existing
monitoring containers are trusted: Prometheus has no HTTP authentication.
It must not be joined to a public or untrusted network.

For subsequent updates, retain both Compose files and the same env file:

```sh
docker-compose --env-file "$HOME/.config/shadowops/fleet-exporter/config.env" \
  -f compose.yaml -f compose.monitoring.yaml up -d --build
```

In the existing Grafana, use a Prometheus datasource named ShadowOps Fleet
with URL `http://fleet-prometheus:9090` and import `fleet-dashboard.json`
using that datasource. This is a private container-to-container path;
no additional published ports or Grafana instance are needed.

Verify the Prometheus query locally:

```sh
curl -fsSG http://127.0.0.1:9098/api/v1/query \
  --data-urlencode 'query=shadowops_fleet_observation_fresh'
```

To detach from the monitoring network, run the same command with only
`-f compose.yaml` and `up -d --no-deps prometheus`. Do not use
`down -v`: that would remove the existing metrics volume.

This is an incremental integration for the already-running stack.
Migration to Alloy/Mimir and declarative Grafana provisioning belong in
the monitoring repository after reviewing its existing scrape, tenant
and dashboard configuration.

## Parallel direct Fleet scrape (optional; do not retire Prometheus yet)

After the monitoring stack has created its dedicated internal Docker
network `shadowops-fleet-scrape`, verify the network is internal and use
the reviewed `compose.fleet-direct.yaml` overlay. This attaches only the
exporter to that specific network, while preserving its original private
network for GitHub API access. Never attach it to the general LGTM network.

```sh
test "$(docker network inspect -f '{{.Internal}}' shadowops-fleet-scrape)" = true &&
docker-compose --env-file "$HOME/.config/shadowops/fleet-exporter/config.env" \
  -f compose.yaml -f compose.monitoring.yaml -f compose.fleet-direct.yaml \
  up -d --build --no-deps exporter
```

Alloy may now use `fleet-exporter:9108` on its dedicated network.
Keep the existing federation and Prometheus running while comparing
the direct and federated samples in Mimir. This overlay neither changes
the published localhost port nor exposes the exporter on the host.
Retain all three Compose files on subsequent reconciliations while
direct scraping is enabled.

To roll back, first disable the direct target in Alloy, then recreate
the exporter with only `compose.yaml` and `compose.monitoring.yaml`.
No volumes are removed. Stopping Prometheus requires a separate
decision after checking Chronicles metrics and alert coverage.
