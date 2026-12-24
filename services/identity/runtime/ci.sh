#!/usr/bin/env bash
# Disposable TLS+SCRAM replica set. No real DB, credentials, host chown or sudo.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cert_dir="$(mktemp -d /tmp/identity-runtime-ci-XXXXXXXX)"
container_name="identity-runtime-ci-$$"
cleanup() {
  docker rm -f "$container_name" >/dev/null 2>&1 || true
  rm -rf "$cert_dir"
}
trap cleanup EXIT
python3 - <<'PY'
import socket
sock=socket.socket()
assert sock.connect_ex(('127.0.0.1',27019))!=0, 'Refusing occupied runtime fixture port'
sock.close()
PY
root_pass="$(openssl rand -hex 24)"
app_pass="$(openssl rand -hex 24)"
role_schema_pass="$(openssl rand -hex 24)"
role_bootstrap_pass="$(openssl rand -hex 24)"
role_executor_pass="$(openssl rand -hex 24)"
broad_pass="$(openssl rand -hex 24)"
broad_second_pass="$(openssl rand -hex 24)"
cluster_broad_pass="$(openssl rand -hex 24)"
incomplete_pass="$(openssl rand -hex 24)"
inventory_pass="$(openssl rand -hex 24)"
inventory_recent_pass="$(openssl rand -hex 24)"
history_pass="$(openssl rand -hex 24)"
inventory_history_pass="$(openssl rand -hex 24)"
openssl rand -base64 500 > "$cert_dir/keyfile"
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 \
  -subj /CN=identity-runtime-disposable-ca -keyout "$cert_dir/ca.key" -out "$cert_dir/ca.pem" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj /CN=localhost \
  -keyout "$cert_dir/mongo.key" -out "$cert_dir/mongo.csr" >/dev/null 2>&1
cat > "$cert_dir/mongo.ext" <<'EOF'
subjectAltName=IP:127.0.0.1,DNS:localhost
extendedKeyUsage=serverAuth,clientAuth
keyUsage=digitalSignature,keyEncipherment
basicConstraints=CA:FALSE
EOF
openssl x509 -req -in "$cert_dir/mongo.csr" -CA "$cert_dir/ca.pem" -CAkey "$cert_dir/ca.key" \
  -CAcreateserial -days 1 -sha256 -extfile "$cert_dir/mongo.ext" -out "$cert_dir/mongo.crt" >/dev/null 2>&1
cat "$cert_dir/mongo.key" "$cert_dir/mongo.crt" > "$cert_dir/mongo.pem"

# Copy private fixture files inside the disposable container before dropping to
# the Mongo UID. Never chown arbitrary host files or touch an existing volume.
docker run --rm -d --name "$container_name" --network host --tmpfs /data/db:rw,size=512m \
  -v "$cert_dir:/fixtures:ro" --entrypoint bash mongo:7.0 -c '
    cp /fixtures/keyfile /tmp/keyfile
    cp /fixtures/mongo.pem /tmp/mongo.pem
    cp /fixtures/ca.pem /tmp/ca.pem
    chown mongodb:mongodb /tmp/keyfile /tmp/mongo.pem /data/db
    chmod 400 /tmp/keyfile /tmp/mongo.pem
    exec gosu mongodb mongod --replSet identity-runtime-rs --keyFile /tmp/keyfile \
      --bind_ip 127.0.0.1 --port 27019 --wiredTigerCacheSizeGB 0.25 \
      --tlsMode requireTLS --tlsCertificateKeyFile /tmp/mongo.pem --tlsCAFile /tmp/ca.pem \
      --tlsAllowConnectionsWithoutCertificates
  '
mongo_eval() {
  docker exec "$container_name" mongosh --quiet --norc --tls --tlsCAFile /tmp/ca.pem \
    'mongodb://127.0.0.1:27019/?directConnection=true' --eval "$1"
}
ready=false
for attempt in {1..60}; do
  if mongo_eval 'print(db.adminCommand({ping:1}).ok)' 2>/dev/null | grep -qx 1; then ready=true; break; fi
  sleep 1
done
[[ "$ready" == true ]]
mongo_eval 'print(rs.initiate({_id:"identity-runtime-rs",members:[{_id:0,host:"127.0.0.1:27019"}]}).ok)'
ready=false
for attempt in {1..60}; do
  if mongo_eval 'print(db.hello().isWritablePrimary)' 2>/dev/null | grep -qx true; then ready=true; break; fi
  sleep 1
done
[[ "$ready" == true ]]
docker exec -e RUNTIME_ROOT_PASS="$root_pass" "$container_name" mongosh --quiet --norc --tls --tlsCAFile /tmp/ca.pem \
  'mongodb://127.0.0.1:27019/?directConnection=true' \
  --eval 'print(db.getSiblingDB("admin").createUser({user:"identity_root",pwd:process.env.RUNTIME_ROOT_PASS,roles:[{role:"root",db:"admin"}]}).ok)'
docker cp "$repo_root/services/identity/runtime/seed-runtime-fixture.mongosh.js" "$container_name:/tmp/seed.js" >/dev/null
docker exec -e RUNTIME_ROOT_PASS="$root_pass" -e RUNTIME_APP_PASS="$app_pass" \
  -e RUNTIME_BROAD_PASS="$broad_pass" -e RUNTIME_BROAD_SECOND_PASS="$broad_second_pass" -e RUNTIME_CLUSTER_BROAD_PASS="$cluster_broad_pass" -e RUNTIME_INCOMPLETE_PASS="$incomplete_pass" -e RUNTIME_INVENTORY_PASS="$inventory_pass" -e RUNTIME_INVENTORY_RECENT_PASS="$inventory_recent_pass" -e RUNTIME_HISTORY_PASS="$history_pass" -e RUNTIME_INVENTORY_HISTORY_PASS="$inventory_history_pass" \
  "$container_name" mongosh --quiet --norc --tls --tlsCAFile /tmp/ca.pem \
  'mongodb://127.0.0.1:27019/?directConnection=true' --eval 'load("/tmp/seed.js")'

docker cp "$repo_root/services/identity/cmd/role-operator/tls-fixture.mongosh.js" "$container_name:/tmp/role-seed.js" >/dev/null
docker exec -e RUNTIME_ROOT_PASS="$root_pass" -e ROLE_TEST_SCHEMA_PASS="$role_schema_pass" -e ROLE_TEST_BOOTSTRAP_PASS="$role_bootstrap_pass" -e ROLE_TEST_EXECUTOR_PASS="$role_executor_pass" \
  "$container_name" mongosh --quiet --norc --tls --tlsCAFile /tmp/ca.pem \
  'mongodb://127.0.0.1:27019/?directConnection=true' --eval 'load("/tmp/role-seed.js")'

suffix='?replicaSet=identity-runtime-rs&directConnection=true&tls=true&authSource=shadowops_identity_staging'
export IDENTITY_RUNTIME_MONGO_URL="mongodb://identity_runtime:$app_pass@127.0.0.1:27019/shadowops_identity_staging$suffix"
export IDENTITY_RUNTIME_INVENTORY_URI="mongodb://identity_inventory:$inventory_pass@127.0.0.1:27019/shadowops_identity_staging$suffix"
export IDENTITY_RUNTIME_INVENTORY_RECENT_URI="mongodb://identity_inventory_recent:$inventory_recent_pass@127.0.0.1:27019/shadowops_identity_staging$suffix"
export IDENTITY_RUNTIME_HISTORY_URI="mongodb://identity_runtime_history:$history_pass@127.0.0.1:27019/shadowops_identity_staging$suffix"
export IDENTITY_RUNTIME_INVENTORY_HISTORY_URI="mongodb://identity_inventory_history:$inventory_history_pass@127.0.0.1:27019/shadowops_identity_staging$suffix"
export IDENTITY_RUNTIME_BROAD_URI="mongodb://identity_broad:$broad_pass@127.0.0.1:27019/shadowops_identity_staging$suffix"
export IDENTITY_RUNTIME_BROAD_SECOND_URI="mongodb://identity_broad_second:$broad_second_pass@127.0.0.1:27019/shadowops_identity_staging$suffix"
export IDENTITY_RUNTIME_CLUSTER_BROAD_URI="mongodb://identity_cluster_broad:$cluster_broad_pass@127.0.0.1:27019/shadowops_identity_staging$suffix"
export IDENTITY_RUNTIME_INCOMPLETE_URI="mongodb://identity_incomplete:$incomplete_pass@127.0.0.1:27019/shadowops_identity_staging$suffix"
export IDENTITY_RUNTIME_ADMIN_URI="mongodb://identity_root:$root_pass@127.0.0.1:27019/shadowops_identity_staging?replicaSet=identity-runtime-rs&directConnection=true&tls=true&authSource=admin"
export IDENTITY_RUNTIME_MONGO_CA_FILE="$cert_dir/ca.pem"
cd "$repo_root/services/identity"
go test -race -count=1 -v ./runtime -run 'TestServiceRuntime'

export ROLE_TEST_SCHEMA_URI="mongodb://role_test_schema:$role_schema_pass@127.0.0.1:27019/shadowops_identity_staging$suffix&tlsCAFile=$cert_dir/ca.pem"
export ROLE_TEST_BOOTSTRAP_URI="mongodb://role_test_bootstrap:$role_bootstrap_pass@127.0.0.1:27019/shadowops_identity_staging$suffix&tlsCAFile=$cert_dir/ca.pem"
export ROLE_TEST_EXECUTOR_URI="mongodb://role_test_executor:$role_executor_pass@127.0.0.1:27019/shadowops_identity_staging$suffix&tlsCAFile=$cert_dir/ca.pem"
go test -race -count=1 -v ./cmd/role-operator -run '^TestAuthenticatedTLSRoleCommand$'

go test -race -count=1 -v ./revocation -run '^TestAuthenticatedTLSNativeLifecycle$'

go test -race -count=1 -v ./issuance -run '^TestAuthenticatedTLSNativeStepUp$'
