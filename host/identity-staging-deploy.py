#!/usr/bin/env python3
"""Root-owned Identity staging release only. Fixed files/project, no caller shell or secrets."""
from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from datetime import datetime, timezone, timedelta

sys.path.insert(0, '/usr/local/lib/shadowops')
from identity_staging_bundle import BundleError, DATABASE, service_config, validate
from identity_staging_host_catalog import trusted_catalog_root
from identity_staging_backup import BackupError, MAX_BYTES, decrypt_snapshot
from shared_a1_host_guard import verify_shared_a1_containers

ROOT = Path('/etc/shadowops/identity-staging')
STATE = Path('/var/lib/shadowops/identity-staging')
POLICY = ROOT / 'compose.yaml'
PROJECT = 'shadowops-identity-staging'
SERVICES = {'identity', 'identity-mongo', 'identity-tunnel'}
IMAGE = 'ghcr.io/evilsysadmin/shadowops-identity@'
MONGO_IMAGE = 'mongo@sha256:8bb4442761a63a8dda452744082cdac9644b429807eb977b42324a63cef59ca4'
TUNNEL_IMAGE = 'cloudflare/cloudflared@sha256:b269e8abd07a5bf6f3f4be65d5050b2174eca89c56a0241a8ff32a16aec454e4'
DIGEST = re.compile(r'sha256:[a-f0-9]{64}')
SHA = re.compile(r'[a-f0-9]{40}')
VAULT = re.compile(r'ocid1\.vault\.[A-Za-z0-9._-]{10,200}')
SDK = '/opt/shadowops/oci-venv/bin/python'
VAULT_READER = '''
import base64, os, oci
signer=oci.auth.signers.InstancePrincipalsSecurityTokenSigner()
client=oci.secrets.SecretsClient(config={},signer=signer)
b=client.get_secret_bundle_by_name(secret_name="identity-staging-operator-bundle",vault_id=os.environ["VAULT_ID"],stage="CURRENT").data
print(b.secret_bundle_content.content)
'''


class DeployError(ValueError):
    pass


# Finite, nonsecret stage labels for failures of an admitted, fixed host deploy.
# No exception messages, command lines, image values, or Vault data cross OCI.
DEPLOY_PHASES = frozenset((
    'source', 'custody', 'images', 'database-start',
    'database-ready', 'database-bootstrap', 'services-start',
    'custody-atlas', 'custody-host', 'custody-identity',
    'custody-vault', 'custody-backup', 'custody-config',
))


class DeployPhaseError(DeployError):
    def __init__(self, phase):
        if phase not in DEPLOY_PHASES:
            raise DeployError('Unknown fixed deploy phase')
        self.phase = phase
        super().__init__('Identity staging phase failed')


@contextmanager
def deployment_phase(phase):
    if phase not in DEPLOY_PHASES:
        raise DeployError('Unknown fixed deploy phase')
    try:
        yield
    except DeployPhaseError:
        # Preserve the more precise nested custody stage.
        raise
    except Exception:
        raise DeployPhaseError(phase) from None


def request(operation, digest, sha, vault):
    if operation != 'deploy' or not DIGEST.fullmatch(digest) or not SHA.fullmatch(sha) or not VAULT.fullmatch(vault):
        raise DeployError('Invalid fixed release request')


def trusted(path):
    for current in (path, *path.parents):
        meta = current.lstat()
        if stat.S_ISLNK(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
            raise DeployError('Untrusted installed release policy')


def run(args, *, env=None, data=None, timeout=240, runner=subprocess.run):
    result = runner(args, env=env or {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}, input=data,
                    text=True, capture_output=True, timeout=timeout)
    if result.returncode != 0 or not isinstance(result.stdout, str) or len(result.stdout) > 512000:
        raise DeployError('Fixed Identity operation failed')
    return result.stdout


STAGING_VAULT_NAME = "chess-studio-staging"
STAGING_REGION = "eu-frankfurt-1"
IMDS_INSTANCE = "http://169.254.169.254/opc/v2/instance/"


def staging_instance_metadata():
    # IMDSv2 on the adopted A1 only, no proxy, redirects or user input.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    req = urllib.request.Request(IMDS_INSTANCE, headers={"Authorization": "Bearer Oracle"})
    with opener.open(req, timeout=5) as response:
        raw = response.read(65537)
        if response.status != 200 or response.geturl() != IMDS_INSTANCE or len(raw) > 65536:
            raise DeployError("Staging Vault discovery blocked")
    return json.loads(raw)


def discover_staging_vault(*, sdk=None, metadata=staging_instance_metadata):
    """Read-only scoped discovery; existing instance principal, no new IAM."""
    if os.geteuid() != 0:
        raise DeployError("Root operator only")
    try:
        if sdk is None:
            import oci as sdk
        instance = metadata()
        compartment = instance.get("compartmentId", "")
        if (instance.get("displayName") != STAGING_VAULT_NAME
                or instance.get("shape") != "VM.Standard.A1.Flex"
                or not isinstance(compartment, str)
                or not re.fullmatch(r"ocid1\.compartment\.[A-Za-z0-9._-]{10,200}", compartment)):
            raise DeployError("Staging Vault discovery blocked")
        signer = sdk.auth.signers.InstancePrincipalsSecurityTokenSigner()
        if signer.region != STAGING_REGION:
            raise DeployError("Staging Vault discovery blocked")
        client = sdk.key_management.KmsVaultClient(
            config={"region": STAGING_REGION}, signer=signer, timeout=(5, 15),
            retry_strategy=sdk.retry.NoneRetryStrategy())
        matches = []
        page = None
        seen = set()
        for _ in range(10):
            fields = {"limit": 100}
            if page is not None:
                fields["page"] = page
            response = client.list_vaults(compartment, **fields)
            if not isinstance(response.data, list) or len(response.data) > 100:
                raise DeployError("Staging Vault discovery blocked")
            for row in response.data:
                if (getattr(row, "display_name", None) == STAGING_VAULT_NAME
                        and getattr(row, "lifecycle_state", None) == "ACTIVE"):
                    matches.append(row)
            page = response.headers.get("opc-next-page")
            if not page:
                break
            if not isinstance(page, str) or len(page) > 2048 or page in seen:
                raise DeployError("Staging Vault discovery blocked")
            seen.add(page)
        else:
            raise DeployError("Staging Vault discovery blocked")
        if len(matches) != 1:
            raise DeployError("Staging Vault discovery blocked")
        vault = matches[0]
        if (getattr(vault, "compartment_id", None) != compartment
                or not isinstance(vault.id, str)
                or not VAULT.fullmatch(vault.id)
                or not vault.id.startswith("ocid1.vault.oc1." + STAGING_REGION + ".")):
            raise DeployError("Staging Vault discovery blocked")
        return vault.id
    except Exception:
        # No raw OCI/metadata exception, identifiers or secret material.
        raise DeployError("Staging Vault discovery blocked") from None


def read_bundle(vault, runner=subprocess.run, *, registered_root=None):
    encoded = run([SDK, '-I', '-c', VAULT_READER], env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'VAULT_ID': vault}, timeout=60, runner=runner)
    try:
        raw = base64.b64decode(encoded.strip(), validate=True)
        if len(raw) > 24000:
            raise ValueError('oversize')
        value = json.loads(raw)
        validate(value, registered_root=registered_root)
        return value
    except (ValueError, TypeError, KeyError):
        raise DeployError('Invalid private Identity Vault bundle') from None


def registered_service_config(vault, runner=subprocess.run):
    """Read registered custody in memory; do not activate or write config."""
    root = trusted_catalog_root()
    return service_config(read_bundle(vault, runner=runner, registered_root=root),
                          registered_root=root)


def require_admin_backup(bundle, state=STATE, now=None, expected_uid=0):
    """Require a recent authenticated v2 backup before enabling inventory."""
    if 'admin_inventory' not in bundle:
        return
    now=now or datetime.now(timezone.utc)
    try:
        directory=state/'backups'; receipt_path=state/'last-backup.json'
        for path in (state,directory,receipt_path):
            info=path.lstat()
            if stat.S_ISLNK(info.st_mode) or info.st_uid!=expected_uid or info.st_mode&0o077:
                raise DeployError('Private backup evidence required')
        if not stat.S_ISDIR(directory.stat().st_mode) or not stat.S_ISREG(receipt_path.stat().st_mode) or receipt_path.stat().st_size>8192:
            raise DeployError('Private backup evidence required')
        receipt=json.loads(receipt_path.read_text())
        created=datetime.fromisoformat(receipt['created_at'])
        if created.tzinfo is None or created>now+timedelta(minutes=5) or now-created>timedelta(hours=24) or receipt.get('environment')!='staging' or not re.fullmatch('[a-f0-9]{64}',receipt.get('sha256','')):
            raise DeployError('Recent staging backup required')
        candidates=list(directory.glob('*.fernet'))
        if len(candidates)>10000: raise DeployError('Backup inventory exceeds bound')
        for path in candidates:
            meta=path.lstat()
            if stat.S_ISLNK(meta.st_mode) or not stat.S_ISREG(meta.st_mode) or meta.st_uid!=expected_uid or meta.st_mode&0o077 or meta.st_size>2*MAX_BYTES: continue
            encrypted=path.read_bytes()
            if hashlib.sha256(encrypted).hexdigest()!=receipt['sha256']: continue
            if decrypt_snapshot(encrypted,bundle['backup_key'])['schema']!=2: raise DeployError('Schema 2 backup required')
            return
        raise DeployError('Authenticated backup not found')
    except (OSError,ValueError,TypeError,KeyError,BackupError,OverflowError):
        raise DeployError('Recent authenticated schema 2 backup required') from None


def write_private(path, data, uid=0):
    if path.is_symlink():
        raise DeployError('Unsafe private destination')
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix='.identity-')
    try:
        os.fchmod(fd, 0o400)
        os.fchown(fd, uid, uid)
        with os.fdopen(fd, 'w') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def prepare(bundle):
    validate(bundle)
    mongo = ROOT / 'mongo'
    if mongo.is_symlink():
        raise DeployError('Unsafe database configuration directory')
    mongo.mkdir(mode=0o500, exist_ok=True)
    os.chown(mongo, 999, 999)
    os.chmod(mongo, 0o500)
    write_private(mongo / 'replica.key', bundle['mongo_replica_key'], 999)
    write_private(mongo / 'mongo.pem', bundle['mongo_certificate_key_pem'], 999)
    write_private(mongo / 'ca.pem', bundle['ca_certificate_pem'], 999)
    write_private(ROOT / 'service.json', json.dumps(service_config(bundle)), 65532)
    write_private(ROOT / 'ca.pem', bundle['ca_certificate_pem'], 65532)
    write_private(ROOT / 'tunnel.env', "TUNNEL_TOKEN='" + bundle['tunnel_token'] + "'\n")


def bootstrap_script(bundle):
    # Private script travels on stdin, never in OCI commands, argv or logs.
    # The localhost exception can initialize ONLY an empty database. A wrong
    # credential on an existing database fails rather than replacing users.
    validate(bundle)
    prefix = 'const rootPassword=' + json.dumps(bundle['mongo_root_password']) + ';\n'
    prefix += 'const appPassword=' + json.dumps(bundle['mongo_application_password']) + ';\n'
    prefix += 'const adminEnabled=' + ('true' if 'admin_inventory' in bundle else 'false') + ';\n'
    prefix += 'const inventoryPassword=' + json.dumps(bundle.get('admin_inventory',{}).get('mongo_password','')) + ';\n'
    return prefix + '''
const hello=db.adminCommand({hello:1});
if (hello.setName && hello.setName !== 'identity-staging-rs') throw new Error('wrong replica');
if (!hello.setName) {
  const init=rs.initiate({_id:'identity-staging-rs',members:[{_id:0,host:'identity-mongo:27017'}]});
  if (init.ok !== 1) throw new Error('replica initialization failed');
}
for (let i=0; i<60 && !db.hello().isWritablePrimary; i++) sleep(1000);
if (!db.hello().isWritablePrimary) throw new Error('no primary');
const admin=db.getSiblingDB('admin');
function authenticated(result) { return result === true || result === 1 || (result && result.ok === 1); }
try {
  if (!authenticated(admin.auth('identity_root',rootPassword))) throw new Error('not authenticated');
} catch (_) {
  admin.createUser({user:'identity_root',pwd:rootPassword,roles:[{role:'root',db:'admin'}]});
  if (!authenticated(admin.auth('identity_root',rootPassword))) throw new Error('root authentication failed');
}
const stage=db.getSiblingDB('shadowops_identity_staging');
// Existing credentials and user bindings are checked before any role changes.
if (stage.getUser('identity_runtime') && !authenticated(stage.auth('identity_runtime',appPassword))) throw new Error('application credential mismatch');
if (!authenticated(admin.auth('identity_root',rootPassword))) throw new Error('root reauthentication failed');
if (!adminEnabled && stage.getUser('identity_inventory')) throw new Error('inventory disable requires a separate revocation procedure');
if (adminEnabled && stage.getUser('identity_inventory')) {
  const user=stage.getUser('identity_inventory');
  if (user.roles.length !== 1 || user.roles[0].role !== 'identity_inventory' || user.roles[0].db !== stage.getName()) throw new Error('inventory user role mismatch');
  if (!authenticated(stage.auth('identity_inventory',inventoryPassword))) throw new Error('inventory credential mismatch');
}
if (!authenticated(admin.auth('identity_root',rootPassword))) throw new Error('root reauthentication failed');
const privileges=[
 {resource:{db:stage.getName(),collection:'pending_accounts'},actions:['find','insert','update','createIndex','listIndexes']},
 {resource:{db:stage.getName(),collection:'sessions'},actions:['find','insert','update','remove','createIndex','listIndexes']},
 {resource:{db:stage.getName(),collection:'staging_cka_tokens'},actions:['find','insert','update','createIndex','listIndexes']}
];
if (adminEnabled) {
 for (const name of ['admin_inventory_audit','staging_application_access_history']) {
  const infos=stage.getCollectionInfos({name});
  if (infos.length>1 || (infos.length===1 && (infos[0].type!=='collection' || Object.keys(infos[0].options||{}).length!==0))) throw new Error('unsafe administrative collection');
  if (infos.length===0) stage.createCollection(name);
  if (stage.getCollection(name).getIndexes().some(index=>Object.prototype.hasOwnProperty.call(index,'expireAfterSeconds'))) throw new Error('unexpected administrative TTL index');
 }
 privileges.push({resource:{db:stage.getName(),collection:'staging_application_access_history'},actions:['insert','update']});
 const inventoryPrivileges=[
  {resource:{db:stage.getName(),collection:'pending_accounts'},actions:['find','update']},
  {resource:{db:stage.getName(),collection:'sessions'},actions:['find','update']},
  {resource:{db:stage.getName(),collection:'admin_inventory_audit'},actions:['insert']},
  {resource:{db:stage.getName(),collection:'staging_application_access_history'},actions:['find']}
 ];
 if (stage.getRole('identity_inventory')) stage.updateRole('identity_inventory',{roles:[],privileges:inventoryPrivileges});
 else stage.createRole({role:'identity_inventory',roles:[],privileges:inventoryPrivileges});
 if (!stage.getUser('identity_inventory')) stage.createUser({user:'identity_inventory',pwd:inventoryPassword,roles:[{role:'identity_inventory',db:stage.getName()}]});
}
if (stage.getRole('identity_runtime')) stage.updateRole('identity_runtime',{roles:[],privileges});
else stage.createRole({role:'identity_runtime',roles:[],privileges});
if (stage.getUser('identity_runtime')) {
  // Existing password was checked before role updates; never reset it.
} else stage.createUser({user:'identity_runtime',pwd:appPassword,roles:[{role:'identity_runtime',db:stage.getName()}]});
print('IDENTITY_STAGING_DATABASE_READY');
'''


def assert_compose(config, digest):
    if config.get('name') != PROJECT or set(config.get('services', {})) != SERVICES:
        raise DeployError('Wrong Identity project')
    images = {'identity': IMAGE + digest, 'identity-mongo': MONGO_IMAGE, 'identity-tunnel': TUNNEL_IMAGE}
    for name, service in config['services'].items():
        if service.get('image') != images[name] or service.get('platform') != 'linux/arm64':
            raise DeployError('Unadmitted image')
        if service.get('ports') or service.get('network_mode') or service.get('privileged') or service.get('devices') or service.get('pid') or service.get('build'):
            raise DeployError('Unexpected host authority')
        if service.get('read_only') is not True or service.get('cap_drop') != ['ALL'] or 'no-new-privileges:true' not in service.get('security_opt', []):
            raise DeployError('Container hardening missing')
        expected_user = '999:999' if name == 'identity-mongo' else '65532:65532'
        if service.get('user') != expected_user:
            raise DeployError('Wrong runtime user')
        allowed = {
            'identity': {('/etc/shadowops/identity-staging/service.json', '/run/secrets/identity-staging.json', 'bind', True)},
            'identity-mongo': {('identity-data', '/data/db', 'volume', False), ('/etc/shadowops/identity-staging/mongo', '/run/identity', 'bind', True)},
            'identity-tunnel': {('/etc/shadowops/identity-staging/ca.pem', '/run/identity/ca.pem', 'bind', True)},
        }
        mounts = {(v.get('source'), v.get('target'), v.get('type'), bool(v.get('read_only'))) for v in service.get('volumes', [])}
        if mounts != allowed[name]:
            raise DeployError('Unexpected filesystem authority')
    networks = config.get('networks', {})
    if set(networks) != {'database', 'origin', 'tunnel-egress'} or networks['database'].get('internal') is not True or networks['origin'].get('internal') is not True:
        raise DeployError('Identity network isolation missing')


def assert_existing_identity_containers(rows):
    counts = {}
    for row in rows:
        labels = row.get('Labels') or {}
        if labels.get('com.docker.compose.project') != PROJECT:
            continue
        service = labels.get('com.docker.compose.service')
        counts[service] = counts.get(service, 0) + 1
        if service not in SERVICES or counts[service] > 1 or row.get('Bindings'):
            raise DeployError('Identity project collision or published port')
        if service == 'identity':
            mounts = row.get('Mounts')
            if not isinstance(mounts, list):
                raise DeployError('Identity configuration mount unavailable')
            configs = [m for m in mounts if m.get('Destination') == '/run/secrets/identity-staging.json']
            if len(configs) != 1 or configs[0].get('Source') != '/etc/shadowops/identity-staging/service.json' or configs[0].get('RW') is not False:
                raise DeployError('Local deploy cannot replace non-local Identity configuration')


def identity_ownership_guard():
    # Inspect only labels and configured port bindings, including stopped containers.
    ids = run(['docker', 'ps', '-aq', '--filter', 'label=com.docker.compose.project=' + PROJECT]).splitlines()
    if len(ids) > 3 or any(not re.fullmatch('[a-f0-9]{12,64}', value) for value in ids):
        raise DeployError('Ambiguous Identity containers')
    if ids:
        rows = run(['docker', 'inspect', '--format', '{"Labels":{{json .Config.Labels}},"Bindings":{{json .HostConfig.PortBindings}},"Mounts":{{json .Mounts}}}', *ids])
        assert_existing_identity_containers([json.loads(line) for line in rows.splitlines()])
    # Never adopt an existing foreign volume/network with a matching name.
    resources = [('volume', PROJECT + '-data')] + [('network', PROJECT + '-' + n) for n in ('database', 'origin', 'tunnel-egress')]
    for kind, name in resources:
        found = run(['docker', kind, 'ls', '--filter', 'name=^' + name + '$', '--format', '{{.Name}}']).splitlines()
        if not found:
            continue
        if found != [name]:
            raise DeployError('Ambiguous Identity resource')
        labels = json.loads(run(['docker', kind, 'inspect', name, '--format', '{{json .Labels}}'])) or {}
        if labels.get('com.docker.compose.project') != PROJECT:
            raise DeployError('Identity resource already owned elsewhere')


def reject_atlas_active(state):
    marker = state / 'atlas-active'
    if marker.exists() or marker.is_symlink():
        raise DeployError('Local deploy blocked while Atlas is active')


def deploy(digest, sha, vault):
    with deployment_phase('source'):
        request('deploy', digest, sha, vault)
        if os.geteuid() != 0:
            raise DeployError('Root-owned operator installation required')
        trusted(POLICY)
        trusted(STATE)
        for path in (ROOT, STATE):
            if path.is_symlink() or path.stat().st_uid != 0 or path.stat().st_mode & 0o077:
                raise DeployError('Private root directory required')
    with (STATE / 'deploy.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with deployment_phase('custody'):
            with deployment_phase('custody-atlas'):
                reject_atlas_active(STATE)
            with deployment_phase('custody-host'):
                verify_shared_a1_containers()
            with deployment_phase('custody-identity'):
                identity_ownership_guard()
            with deployment_phase('custody-vault'):
                bundle = read_bundle(vault)
            with deployment_phase('custody-backup'):
                require_admin_backup(bundle)
            with deployment_phase('custody-config'):
                prepare(bundle)
        with deployment_phase('images'):
            env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'IDENTITY_IMAGE_DIGEST': digest}
            compose = ['docker', 'compose', '--project-directory', str(ROOT), '-f', str(POLICY)]
            config = json.loads(run(compose + ['config', '--format', 'json'], env=env))
            assert_compose(config, digest)
            # Only our exact Compose project. Never stack with another file or delete a volume.
            run(compose + ['pull', 'identity-mongo', 'identity', 'identity-tunnel'], env=env)
            labels = json.loads(run(['docker', 'image', 'inspect', IMAGE + digest, '--format', '{{json .Config.Labels}}'])) or {}
            if labels.get('org.opencontainers.image.revision') != sha or labels.get('org.opencontainers.image.source') != 'https://github.com/evilsysadmin/shadowops-infra':
                raise DeployError('Image source receipt does not match the admitted request')
            verify_shared_a1_containers()
            identity_ownership_guard()
        with deployment_phase('database-start'):
            run(compose + ['up', '-d', '--no-build', '--no-deps', 'identity-mongo'], env=env)
            container = run(compose + ['ps', '-q', 'identity-mongo'], env=env).strip()
            if not re.fullmatch('[a-f0-9]{12,64}', container):
                raise DeployError('Ambiguous Identity database container')
        with deployment_phase('database-ready'):
            # mongod may still be starting. All retries are bounded and scoped to our container.
            import time
            for attempt in range(30):
                try:
                    run(['docker','exec',container,'mongosh','--quiet','--norc','--tls','--tlsCAFile','/run/identity/ca.pem',
                         'mongodb://127.0.0.1:27017/?directConnection=true','--eval','if (db.adminCommand({ping:1}).ok !== 1) quit(1)'], timeout=5)
                    break
                except DeployError:
                    if attempt == 29:
                        raise
                    time.sleep(1)
        with deployment_phase('database-bootstrap'):
            run(['docker', 'exec', '-i', container, 'mongosh', '--quiet', '--norc', '--tls', '--tlsCAFile',
                 '/run/identity/ca.pem', 'mongodb://127.0.0.1:27017/?directConnection=true', '--file', '/dev/stdin'],
                data=bootstrap_script(bundle), timeout=100)
        with deployment_phase('services-start'):
            run(compose + ['up', '-d', '--wait', '--wait-timeout', '150', '--no-build', '--pull', 'never', '--force-recreate', 'identity', 'identity-tunnel'], env=env)
        write_private(STATE / 'last-started.json', json.dumps({'source_sha': sha, 'digest': digest, 'public_login_verified': False}) + '\n')
        print('IDENTITY_STAGING_SERVICE_STARTED source_sha=' + sha + ' digest=' + digest)



# Only the root-owned fixed wrapper may inspect Docker state. No arbitrary
# Docker commands, secrets, logs, mounts, or process environment are exposed.
# The three statuses are useful after an interrupted signed-image rollout.
STATUS_SERVICES = ('identity-mongo', 'identity', 'identity-tunnel')
STATUS_STATES = frozenset({'running', 'created', 'exited', 'restarting', 'paused', 'removing', 'dead'})
STATUS_HEALTH = frozenset({'healthy', 'starting', 'unhealthy', 'none'})
STATUS_INVALID = 'IDENTITY_CONTAINERS_INVALID_STATE'
STATUS_INACCESSIBLE = 'IDENTITY_CONTAINERS_DOCKER_INACCESSIBLE'
STATUS_COLLISION = 'IDENTITY_CONTAINERS_COLLISION'


def bounded_identity_status(*, command=run, uid=os.geteuid, docker_available=None):
    """Return ONLY a fixed, secretless three-service receipt or a finite error."""
    if uid() != 0:
        return STATUS_INACCESSIBLE
    if docker_available is None:
        from shutil import which
        docker_available = which('docker', path='/usr/sbin:/usr/bin:/sbin:/bin') is not None
    if not docker_available:
        return 'IDENTITY_CONTAINERS_DOCKER_UNAVAILABLE'
    try:
        # A non-root OCI agent may not access docker.sock; sudo delegates only
        # this narrowly validated operation, never docker or a general shell.
        command(['docker', 'info', '--format', '{{.ServerVersion}}'], timeout=8)
        rows = []
        for service in STATUS_SERVICES:
            ids = command([
                'docker', 'ps', '-aq',
                '--filter', 'label=com.docker.compose.project=' + PROJECT,
                '--filter', 'label=com.docker.compose.service=' + service,
            ], timeout=8).splitlines()
            if not ids:
                state, health = 'missing', 'none'
            else:
                if len(ids) != 1 or not re.fullmatch(r'[a-f0-9]{12,64}', ids[0]):
                    return STATUS_COLLISION
                state_health = command([
                    'docker', 'inspect', '--format',
                    '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}',
                    ids[0],
                ], timeout=8).strip().split()
                if len(state_health) != 2:
                    return STATUS_INVALID
                state, health = state_health
                if state not in STATUS_STATES or health not in STATUS_HEALTH:
                    return STATUS_INVALID
            rows.append('IDENTITY_CONTAINER service=' + service +
                        ' status=' + state + ' health=' + health)
        return '\n'.join(rows)
    except (DeployError, OSError, subprocess.TimeoutExpired):
        return STATUS_INACCESSIBLE


def main():
    # Exact fixed sudoers command: no args, path, shell or service selection.
    if sys.argv[1:] == ['status']:
        try:
            trusted(Path('/usr/local/sbin/shadowops-identity-staging'))
            print(bounded_identity_status())
            return 0
        except Exception:
            print(STATUS_INACCESSIBLE)
            return 1
    try:
        if len(sys.argv) != 5:
            raise DeployError('Expected fixed deploy request')
        request(*sys.argv[1:])
        deploy(*sys.argv[2:])
    except Exception as exc:
        # Keep the historic type marker while optionally adding one closed
        # nonsecret phase. Never print an underlying exception or Docker text.
        kind = 'DeployError' if isinstance(exc, DeployPhaseError) else type(exc).__name__
        phase = ' phase=' + exc.phase if isinstance(exc, DeployPhaseError) else ''
        print('IDENTITY_STAGING_DEPLOY_BLOCKED type=' + kind + phase)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
