#!/opt/shadowops/oci-venv/bin/python -I
"""Root-only staging candidate setup or active backup reader rebind. Never changes the running service."""
import base64
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode=True
LIB=Path("/usr/local/lib/shadowops")
REPO=Path("/opt/shadowops-infra")
ROOT=Path("/etc/shadowops/identity-staging")
STATE=Path("/var/lib/shadowops/identity-staging")
SERVICE=ROOT/"atlas-lifecycle-v3-service.json"
BACKUP=ROOT/"atlas-backup-v3.json"
LOCATOR=STATE/"backup-vault"
SBIN=Path("/usr/local/sbin")
WRAPPER=SBIN/"shadowops-identity-atlas-lifecycle-prepare"
VAULT=re.compile(r"ocid1\.vault\.oc1\.eu-frankfurt-1\.[A-Za-z0-9._-]{10,180}\Z")
SHA=re.compile(r"[a-f0-9]{40}\Z")
ENV={"PATH":"/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin","HOME":"/root",
     "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","NO_PROXY":"*"}


def check(condition):
    if not condition:raise ValueError("candidate host admission blocked")


def trusted(path,directory=False):
    for parent in path.parents:
        meta=parent.lstat()
        check(stat.S_ISDIR(meta.st_mode) and meta.st_uid==0 and not meta.st_mode&0o022)
    meta=path.lstat()
    check((stat.S_ISDIR if directory else stat.S_ISREG)(meta.st_mode)
          and meta.st_uid==0 and not meta.st_mode&0o022
          and (directory or meta.st_nlink==1))


def output(args,timeout=60):
    result=subprocess.run(args,capture_output=True,text=True,timeout=timeout,env=ENV)
    check(result.returncode==0 and isinstance(result.stdout,str) and len(result.stdout)<=1048576)
    return result.stdout


def git(*args):
    result=subprocess.run(["/usr/bin/git","--no-optional-locks","-C",str(REPO),
        "-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null",*args],
        capture_output=True,timeout=20,env=ENV)
    check(result.returncode==0 and len(result.stdout)<=1048576)
    return result.stdout


def verify_policy(reader):
    from identity_staging_host_catalog import trusted_catalog_root
    from identity_staging_registered_reader_policy import verify_installation,read_installed
    root=trusted_catalog_root()
    proof=verify_installation(root)
    check(root==REPO and proof["source_sha"]==reader)
    sources={
        "host/identity-atlas-staging-lifecycle-prepare.py":(WRAPPER,"755"),
        "scripts/identity_staging_lifecycle_candidate_bundle.py":(LIB/"identity_staging_lifecycle_candidate_bundle.py","644"),
        "scripts/identity_staging_lifecycle_host_candidate.py":(LIB/"identity_staging_lifecycle_host_candidate.py","644"),
        "host/identity-atlas-staging-backup-v3.py":(SBIN/"shadowops-identity-atlas-backup-v3","755"),
        "scripts/identity_staging_atlas_backup_v3.py":(LIB/"identity_staging_atlas_backup_v3.py","644"),
        "scripts/identity_staging_atlas_lock.py":(LIB/"identity_staging_atlas_lock.py","644"),
        "scripts/identity_staging_atlas.py":(LIB/"identity_staging_atlas.py","644"),
        "scripts/shared_a1_host_guard.py":(LIB/"shared_a1_host_guard.py","644"),
    }
    for source,(target,mode) in sources.items():
        check(read_installed(target,mode)==git("show",reader+":"+source))
    result=output([str(SBIN/"shadowops-identity-atlas-backup-v3"),"readers"])
    match=re.fullmatch(r"IDENTITY_ATLAS_LIFECYCLE_V3_READERS readers_sha256=([a-f0-9]{64})\n?",result)
    check(match is not None)
    return match.group(1)


def load_helper(name,filename):
    path=SBIN/filename
    trusted(path)
    loader=importlib.machinery.SourceFileLoader(name,str(path))
    spec=importlib.util.spec_from_loader(name,loader)
    module=importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def read_candidate():
    from identity_staging_registered_reader_policy import read_installed
    from identity_staging_lifecycle_candidate_bundle import SECRET_NAME,MAX_BUNDLE,_unique_pairs
    import oci
    vault=read_installed(LOCATOR,"600").decode("ascii").strip()
    check(VAULT.fullmatch(vault))
    signer=oci.auth.signers.InstancePrincipalsSecurityTokenSigner()
    client=oci.secrets.SecretsClient(config={},signer=signer)
    value=client.get_secret_bundle_by_name(secret_name=SECRET_NAME,vault_id=vault,stage="CURRENT").data
    raw=value.secret_bundle_content.content
    check(isinstance(raw,str) and len(raw)<=22000)
    decoded=base64.b64decode(raw,validate=True)
    check(0<len(decoded)<=MAX_BUNDLE)
    return json.loads(decoded,object_pairs_hook=_unique_pairs)


def validate_existing(path,desired,uid,*,prepare):
    try:path.lstat()
    except FileNotFoundError:return False
    meta=path.lstat()
    check(stat.S_ISREG(meta.st_mode) and meta.st_uid==uid and meta.st_gid==uid
          and meta.st_nlink==1 and not meta.st_mode&0o077 and meta.st_size<=131072)
    check(prepare.load_private(path,uid)==desired)
    # No active config may be adopted or overwritten by this preparation.
    check(not prepare.candidate_is_mounted(path))
    return True


# This is the exact backup reader fingerprint domain; keep the prior proof
# independently verifiable even when a new reviewed reader is installed.
BACKUP_READER_LABELS=(
    "host/identity-atlas-staging-backup-v3.py",
    "scripts/identity_staging_atlas_backup_v3.py",
    "scripts/identity_staging_atlas_backup.py",
    "scripts/identity_staging_backup.py",
    "scripts/identity_staging_atlas_restore.py",
    "scripts/identity_staging_atlas_lock.py",
)


def verify_backup_predecessor(old,new):
    from identity_staging_atlas_backup_v3 import readers_digest
    check(SHA.fullmatch(old["reader_sha"]) and SHA.fullmatch(new["reader_sha"])
          and old["reader_sha"]!=new["reader_sha"])
    check(git("rev-parse","--verify","HEAD").decode("ascii").strip()==new["reader_sha"])
    git("merge-base","--is-ancestor",old["reader_sha"],new["reader_sha"])
    expected=readers_digest({label:git("show",old["reader_sha"]+":"+label)
                             for label in BACKUP_READER_LABELS})
    check(expected==old["readers_sha256"])


def inspect_backup_rebind(path,desired,*,prepare,verify_prior=verify_backup_predecessor,uid=0):
    """Only candidate reader metadata can change; never rotate private material."""
    from identity_staging_atlas_backup_v3 import validate_v3_config
    validate_v3_config(desired)
    try: meta=path.lstat()
    except FileNotFoundError: return False,None
    check(stat.S_ISREG(meta.st_mode) and meta.st_uid==uid and meta.st_gid==uid
          and meta.st_nlink==1 and not meta.st_mode&0o077 and meta.st_size<=131072)
    previous=prepare.load_private(path,uid)
    validate_v3_config(previous)
    check(not prepare.candidate_is_mounted(path))
    if previous==desired: return True,None
    excluded={"reader_sha","readers_sha256"}
    check({k:v for k,v in previous.items() if k not in excluded}
          =={k:v for k,v in desired.items() if k not in excluded})
    verify_prior(previous,desired)
    return True,previous


def replace_backup_reader(path,previous,desired,*,prepare,verify_prior=verify_backup_predecessor,uid=0):
    # Caller holds the common exclusive Identity lock. Only this fixed
    # candidate file changes, and its actual key/credential bytes are retained.
    check(inspect_backup_rebind(path,desired,prepare=prepare,verify_prior=verify_prior,uid=uid)==(True,previous))
    fd,temp=tempfile.mkstemp(dir=path.parent,prefix=".atlas-v3-reader-")
    try:
        os.fchmod(fd,0o400)
        os.fchown(fd,uid,uid)
        with os.fdopen(fd,"w") as stream:
            json.dump(desired,stream,separators=(",",":"))
            stream.flush()
            os.fsync(stream.fileno())
        check(inspect_backup_rebind(path,desired,prepare=prepare,verify_prior=verify_prior,uid=uid)==(True,previous))
        os.replace(temp,path)
        parent=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try: os.fsync(parent)
        finally: os.close(parent)
    finally:
        Path(temp).unlink(missing_ok=True)
    check(validate_existing(path,desired,uid,prepare=prepare))


def prepare_locked(reader,reader_fingerprint,*,observe,load_active,read_bundle,prepare,
                   preflight,admit_image,shared,lifecycle_exposed,timer_ready,reader_ready,
                   network_command=output,schema=None,service_path=SERVICE,backup_path=BACKUP,nonce=None):
    from identity_staging_lifecycle_host_candidate import derive,derive_active_backup,verify_schema
    schema=schema or verify_schema
    shared()
    previous=observe()
    active=load_active(previous["config"])
    check(admit_image(previous) is True)
    bundle=read_bundle()
    if lifecycle_exposed():
        # After the durable exposure fence, never reconstruct a service
        # candidate or run schema operations. Only the existing fixed backup
        # config may change its two nonsecret reader fields.
        check(timer_ready() is True and reader_ready() is True)
        backup=derive_active_backup(active,bundle,reader,reader_fingerprint)
        exists,prior=inspect_backup_rebind(backup_path,backup,prepare=prepare)
        check(exists and observe()==previous and load_active(previous["config"])==active
              and read_bundle()==bundle and lifecycle_exposed() and timer_ready() is True and reader_ready() is True)
        if prior is not None:replace_backup_reader(backup_path,prior,backup,prepare=prepare)
        check(validate_existing(backup_path,backup,0,prepare=prepare))
        check(observe()==previous and load_active(previous["config"])==active
              and read_bundle()==bundle and lifecycle_exposed() and timer_ready() is True and reader_ready() is True)
        shared()
        return ("IDENTITY_LIFECYCLE_ACTIVE_BACKUP_READER status="+("rebound" if prior is not None else "current")
                +" reader_sha="+reader+" source_sha="+previous["source_sha"]+" digest="+previous["digest"])
    service,backup=derive(active,bundle,reader,reader_fingerprint)
    # Both destinations must be safe and inactive before either is created.
    service_exists=validate_existing(service_path,service,65532,prepare=prepare)
    backup_exists,prior_backup=inspect_backup_rebind(backup_path,backup,prepare=prepare)
    check(observe()==previous and load_active(previous["config"])==active and read_bundle()==bundle)
    if not service_exists:prepare._write_new(service_path,service,65532)
    if not backup_exists:prepare._write_new(backup_path,backup,0)
    elif prior_backup is not None:replace_backup_reader(backup_path,prior_backup,backup,prepare=prepare)
    check(validate_existing(service_path,service,65532,prepare=prepare)
          and validate_existing(backup_path,backup,0,prepare=prepare))
    # Actual collection-scoped runtime/inventory authentication, no cutover.
    expected="IDENTITY_ATLAS_PREFLIGHT_OK source_sha="+previous["source_sha"]+" digest="+previous["digest"]
    check(preflight(previous,service_path)==expected)
    check(observe()==previous and load_active(previous["config"])==active and read_bundle()==bundle)
    # Separately authenticate the schema-only principal and create only the
    # permanent reviewed journal index. Credentials enter mongosh stdin only.
    suffix=nonce if nonce is not None else secrets.token_hex(12)
    check(re.fullmatch(r"[a-f0-9]{24}",suffix))
    network="shadowops-identity-atlas-backup-"+suffix
    created=False
    try:
        shared()
        network_command(["docker","network","create","--label","shadowops.identity.lifecycle-schema=staging",network])
        created=True
        check(schema(bundle,network)=="IDENTITY_LIFECYCLE_JOURNAL_INDEX_VERIFIED")
    finally:
        if created:network_command(["docker","network","rm",network])
    check(observe()==previous and load_active(previous["config"])==active and read_bundle()==bundle)
    shared()
    return "IDENTITY_LIFECYCLE_CANDIDATE_PREPARED reader_sha="+reader+" source_sha="+previous["source_sha"]+" digest="+previous["digest"]


def main():
    try:
        check(os.geteuid()==0 and sys.argv[1:]==["prepare"])
        trusted(REPO,True)
        trusted(REPO/".git",True)
        reader=git("rev-parse","--verify","HEAD").decode("ascii").strip()
        check(SHA.fullmatch(reader))
        trusted(LIB,True)
        for path in LIB.glob("*.py"):trusted(path)
        sys.path.insert(0,str(LIB))
        from identity_staging_atlas_lock import exclusive
        from identity_staging_atlas_admission import lifecycle_exposed
        from radar_atlas_host_operator import lifecycle_timer_ready
        from radar_atlas_host_observation import HostObservation
        from radar_atlas_private_config import PrivateConfig
        from project_registered_identity_transition import ReleasePolicy
        from radar_identity_image_admission import verify_image
        from shared_a1_host_guard import verify_shared_a1_containers
        fingerprint=verify_policy(reader)
        policy=ReleasePolicy("shadowops-black-protocol",root=REPO)
        prepare=load_helper("candidate_prepare","shadowops-identity-atlas-prepare")
        probe=load_helper("candidate_preflight","shadowops-identity-atlas-preflight")
        observation=HostObservation(registered_policy=policy)
        private=PrivateConfig(prepare,candidate_source=policy.candidate_config,registered_policy=policy)
        prepare.trusted_dir(ROOT)
        prepare.trusted_dir(STATE)
        with exclusive(STATE):
            pending=STATE/"atlas-deploy-pending.json"
            check(not pending.exists() and not pending.is_symlink() and verify_policy(reader)==fingerprint)
            def preflight(previous,path):
                check(path==SERVICE)
                # Constant path and signed observed image, not caller inputs.
                return probe._execute_fixed(previous["digest"],previous["source_sha"],probe.run,None,path)
            result=prepare_locked(reader,fingerprint,observe=observation.observe,load_active=private.load,
                read_bundle=read_candidate,prepare=prepare,preflight=preflight,
                admit_image=lambda release:verify_image(release,registered_policy=policy),shared=verify_shared_a1_containers,
                lifecycle_exposed=lambda:lifecycle_exposed(STATE),timer_ready=lifecycle_timer_ready,
                reader_ready=lambda:verify_policy(reader)==fingerprint)
            check(verify_policy(reader)==fingerprint)
            print(result)
        return 0
    except Exception:
        print("IDENTITY_LIFECYCLE_CANDIDATE_PREPARE_BLOCKED",file=sys.stderr)
        return 1


if __name__=="__main__":raise SystemExit(main())
