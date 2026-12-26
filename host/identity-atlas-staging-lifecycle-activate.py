#!/opt/shadowops/oci-venv/bin/python -I
"""Fixed staging-only root cutover: preflight writer, scope, then expose."""
import base64
from datetime import datetime, timezone
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys

sys.dont_write_bytecode=True
SBIN=Path("/usr/local/sbin")
LIB=Path("/usr/local/lib/shadowops")
REPO=Path("/opt/shadowops-infra")
ROOT=Path("/etc/shadowops/identity-staging")
STATE=Path("/var/lib/shadowops/identity-staging")
WRAPPER=SBIN/"shadowops-identity-lifecycle-activate"
PLAN="lifecycle-v3-activation-plan.json"
SCOPE="lifecycle-v3-scoped.json"
MODES={"stage-writer","scope","enable"}
OLD_TIMERS=("identity-atlas-staging-backup.timer","shadowops-identity-staging-backup.timer")


def require(ok):
    if not ok:
        raise ValueError("Lifecycle activation blocked")


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def read_optional(path,reader):
    try:path.lstat()
    except FileNotFoundError:return None
    return reader(path)


def cutover(mode,reader,fingerprint,*,host):
    """Locked state machine; host provides fixed trusted I/O, not request data."""
    require(mode in MODES)
    from identity_staging_lifecycle_activation import WRITER_CONFIG, ENABLED_CONFIG, derive_configs
    saved=host.read(PLAN)
    current=host.observe()
    previous=current if saved is None else saved["previous"]
    scoped={**previous,"config":WRITER_CONFIG}
    enabled={**previous,"config":ENABLED_CONFIG}
    host.scope_policy.check_pair(previous,scoped)
    host.enable_policy.check_pair(scoped,enabled)
    require(host.pending_clear())
    marker=host.exposed()
    require(current in (previous,scoped,enabled))
    if mode=="stage-writer":
        require(current==previous and not marker and host.read(SCOPE) is None)
    else:
        require(saved is not None)
    old=host.load(previous["config"])
    candidate,writer=host.bundles()
    backup=host.backup_config()
    wanted,exposed=derive_configs(old,host.candidate_config(),backup,candidate,writer,reader,fingerprint)
    plan={"schema":1,"reader_sha":reader,"readers_sha256":fingerprint,"previous":previous,
          "old_sha256":digest(old),"scoped_sha256":digest(wanted),"enabled_sha256":digest(exposed),
          "backup_sha256":digest(backup)}
    require(saved is None or saved==plan)
    def custody_ready():
        return (host.bundles()==(candidate,writer) and host.backup_config()==backup
                and host.load(previous["config"])==old and host.policy_ready())
    def backup_ready(after=None):
        evidence=host.restored(backup)
        if after is not None:
            require(evidence["created_at"]>after)
        return True
    def verify(item,config):
        require(host.observe()==item and host.load(item["config"])==config
                and host.image_admitted(item) and host.probe(item)
                and host.public_sha()==item["source_sha"]
                and host.callbacks_ready(host.scope_policy.consumer.callbacks_for(config)))
    if mode=="stage-writer":
        require(backup_ready() and custody_ready())
        verify(previous,old)
        host.stage(WRITER_CONFIG,wanted)
        host.stage(ENABLED_CONFIG,exposed)
        require(host.probe(scoped) and host.probe(enabled))
        verify(previous,old)
        require(custody_ready() and backup_ready())
        if saved is None:host.write(PLAN,plan)
        return current
    require(host.load(WRITER_CONFIG)==wanted and host.load(ENABLED_CONFIG)==exposed)
    require(custody_ready())
    if mode=="scope":
        require(not marker and current in (previous,scoped))
        prior=host.read(SCOPE)
        if prior is not None:
            require(current==scoped and prior==scope_receipt(plan,prior["scoped_at"]))
        if current==previous:
            host.transition(host.scope_policy,previous,scoped,old,wanted,candidate,
                            custody_ready,backup_ready)
        verify(scoped,wanted)
        require(custody_ready() and backup_ready())
        if prior is None:host.write(SCOPE,scope_receipt(plan,host.now().isoformat()))
        return scoped
    receipt=host.read(SCOPE)
    require(receipt is not None and receipt==scope_receipt(plan,receipt["scoped_at"]))
    after=datetime.fromisoformat(receipt["scoped_at"])
    require(after.tzinfo is not None and after<=host.now() and current in (scoped,enabled))
    require(backup_ready(after) and custody_ready())
    if current==enabled:
        require(marker and host.timer_ready())
        verify(enabled,exposed)
        return enabled
    verify(scoped,wanted)
    host.start_timer()
    require(host.timer_ready() and custody_ready() and backup_ready(after))
    host.transition(host.enable_policy,scoped,enabled,wanted,exposed,candidate,
                    custody_ready,lambda:backup_ready(after))
    require(host.exposed() and host.timer_ready() and custody_ready() and backup_ready(after))
    verify(enabled,exposed)
    return enabled


def scope_receipt(plan,when):
    moment=datetime.fromisoformat(when)
    require(moment.tzinfo is not None and moment.utcoffset().total_seconds()==0)
    return {"schema":1,"plan_sha256":digest(plan),"scoped_at":when}


def read_writer(helper):
    from identity_staging_registered_reader_policy import read_installed
    from identity_staging_lifecycle_candidate_bundle import MAX_BUNDLE,_unique_pairs
    from identity_staging_lifecycle_writer_bundle import SECRET_NAME
    import oci
    vault=read_installed(helper.LOCATOR,"600").decode("ascii").strip()
    require(helper.VAULT.fullmatch(vault))
    signer=oci.auth.signers.InstancePrincipalsSecurityTokenSigner()
    client=oci.secrets.SecretsClient(config={},signer=signer)
    value=client.get_secret_bundle_by_name(secret_name=SECRET_NAME,vault_id=vault,stage="CURRENT").data
    raw=value.secret_bundle_content.content
    require(isinstance(raw,str) and len(raw)<=22000)
    decoded=base64.b64decode(raw,validate=True)
    require(0<len(decoded)<=MAX_BUNDLE)
    return json.loads(decoded,object_pairs_hook=_unique_pairs)


def verify_policy(helper,reader):
    from identity_staging_registered_reader_policy import read_installed
    extra={
        "host/identity-atlas-staging-lifecycle-activate.py":(WRAPPER,"755"),
        "scripts/identity_staging_lifecycle_activation.py":(LIB/"identity_staging_lifecycle_activation.py","644"),
        "scripts/identity_staging_lifecycle_writer_bundle.py":(LIB/"identity_staging_lifecycle_writer_bundle.py","644"),
        **{"scripts/"+name+".py":(LIB/(name+".py"),"644") for name in (
            "radar_atlas_connectivity","identity_staging_atlas_activation","identity_staging_atlas_release_pair",
            "identity_staging_atlas_transition","radar_atlas_release_pair","radar_atlas_activation")},
    }
    for source,(target,bits) in extra.items():
        require(read_installed(target,bits)==helper.git("show",reader+":"+source))
    return helper.verify_policy(reader)


def guest_gate(output,enabled):
    origin="https://id-staging.shadowops.dpdns.org"
    for route in ("prepare","execute"):
        status=output(["/usr/bin/curl","-q","--silent","--show-error","--noproxy","*",
            "--proto","=https","--max-time","12","--max-filesize","65536",
            "--header","Origin: "+origin,"--header","Content-Type: application/json",
            "--header","Cache-Control: no-cache","--data","{}","--output","/dev/null",
            "--write-out","%{http_code}",origin+"/api/identity/admin/accounts/manage/"+route],timeout=18)
        if status!=("401" if enabled else "404"):return False
    return True


class Host:
    def __init__(self,helper,reader,fingerprint):
        from identity_staging_lifecycle_activation import LifecyclePolicy
        from radar_atlas_host_observation import HostObservation
        from radar_atlas_private_config import PrivateConfig
        self.helper,self.reader,self.fingerprint=helper,reader,fingerprint
        self.scope_policy=LifecyclePolicy("scope",root=REPO)
        self.enable_policy=LifecyclePolicy("enable",root=REPO)
        self.observation=HostObservation(registered_policy=self.scope_policy)
        self.prepare=helper.load_helper("activation_prepare","shadowops-identity-atlas-prepare")
        self.preflight=helper.load_helper("activation_preflight","shadowops-identity-atlas-preflight")
        self.backup=helper.load_helper("activation_backup","shadowops-identity-atlas-backup-v3")
        self.private=PrivateConfig(self.prepare,candidate_source=self.scope_policy.candidate_config,registered_policy=self.scope_policy)
        self.enabled_private=PrivateConfig(self.prepare,candidate_source=self.enable_policy.candidate_config,registered_policy=self.enable_policy)
        self.prepare.trusted_dir(ROOT)
        self.prepare.trusted_dir(STATE)
        release=helper.load_helper("activation_release","shadowops-identity-atlas-deploy")
        release.root_file(STATE/"atlas-active",private=True)
        release.root_file(ROOT/"atlas-compose.yaml")

    def now(self):return datetime.now(timezone.utc)
    def read(self,name):
        from identity_staging_atlas_backup_v3 import read_json
        require(name in (PLAN,SCOPE))
        return read_optional(STATE/name,read_json)
    def write(self,name,value):
        require(name in (PLAN,SCOPE))
        self.backup.write_private(STATE/name,canonical(value))
        require(self.read(name)==value)
    def observe(self):return self.observation.observe()
    def public_sha(self):return self.observation.public_sha()
    def pending_clear(self):
        path=STATE/"atlas-deploy-pending.json"
        return not path.exists() and not path.is_symlink()
    def exposed(self):
        from identity_staging_atlas_admission import lifecycle_exposed
        return lifecycle_exposed(STATE)
    def mark_exposed(self):
        from identity_staging_atlas_admission import mark_lifecycle_exposed
        mark_lifecycle_exposed(STATE)
    def policy_ready(self):return verify_policy(self.helper,self.reader)==self.fingerprint
    def load(self,path):return self.private.load(path)
    def candidate_config(self):
        value=self.prepare.load_private(self.helper.SERVICE,65532)
        require(self.helper.validate_existing(self.helper.SERVICE,value,65532,prepare=self.prepare))
        return value
    def backup_config(self):return self.backup.private_config()
    def bundles(self):return self.helper.read_candidate(),read_writer(self.helper)
    def restored(self,config):
        from identity_staging_atlas_backup_v3 import require_v3_restore
        return require_v3_restore(config,STATE)
    def stage(self,path,config):
        private=self.enabled_private if path==self.enable_policy.candidate_config else self.private
        private.stage(path,config)
    def image_admitted(self,item):
        from radar_identity_image_admission import verify_image
        return verify_image(item,registered_policy=self.scope_policy)
    def probe(self,item):
        from radar_atlas_connectivity import connectivity
        from radar_atlas_host_observation import run
        return connectivity(item,preflight=self.preflight,image_admitted=self.image_admitted,
                            runner=lambda args,timeout=120:run(args,timeout=timeout),registered_policy=self.scope_policy)
    def callbacks_ready(self,callbacks):
        current=self.observe()
        return (self.observation.callbacks_ready(callbacks)
                and guest_gate(self.helper.output,self.load(current["config"]).get("admin_lifecycle_enabled") is True))
    def timer_ready(self):
        from radar_atlas_host_operator import lifecycle_timer_ready
        if not lifecycle_timer_ready():return False
        for timer in OLD_TIMERS:
            raw=self.helper.output(["/usr/bin/systemctl","show",timer,"--no-pager","--all",
                                   "--property=ActiveState,UnitFileState"],timeout=10)
            rows=dict(line.split("=",1) for line in raw.splitlines())
            if rows.get("ActiveState")!="inactive" or rows.get("UnitFileState") not in ("disabled",""):return False
        return True
    def start_timer(self):
        from radar_atlas_host_operator import verify_lifecycle_timer_units,lifecycle_timer_ready
        require(verify_lifecycle_timer_units())
        self.helper.output(["/usr/bin/systemctl","daemon-reload"])
        self.helper.output(["/usr/bin/systemctl","enable","--now","identity-atlas-staging-backup-v3.timer"])
        require(lifecycle_timer_ready())
        for timer in OLD_TIMERS:
            raw=self.helper.output(["/usr/bin/systemctl","show",timer,"--no-pager","--all",
                                   "--property=LoadState"],timeout=10)
            if raw=="LoadState=loaded\n":
                self.helper.output(["/usr/bin/systemctl","disable","--now",timer])
            else:require(raw=="LoadState=not-found\n")
        require(self.timer_ready())
    def transition(self,policy,old,new,active,wanted,vault,custody_ready,backup_ready):
        from project_registered_identity_transition import RegisteredCheckpoint
        from radar_atlas_host_operator import compose_run
        from shared_a1_host_guard import verify_shared_a1_containers
        def compose(item,operation):return compose_run(item,operation=operation,registered_policy=policy)
        def activate(item):
            policy.validate_compose(compose(item,"config"),item)
            require(self.policy_ready())
            verify_shared_a1_containers()
            compose(item,"activate")
        return policy.activate_lifecycle(old,new,active=active,wanted=wanted,vault_service=vault,
            journal=RegisteredCheckpoint(STATE,policy=policy),backed_up=backup_ready,
            enabled_before=self.exposed,mark_enabled=self.mark_exposed,backup_timer_ready=self.timer_ready,
            custody_ready=custody_ready,image_admitted=self.image_admitted,observe=self.observe,
            public_sha=self.public_sha,load_config=self.load,stage_config=self.stage,
            compose_config=lambda item:compose(item,"config"),preflight=self.probe,
            callbacks_ready=self.callbacks_ready,activate=activate)


def main():
    phase="admission"
    try:
        require(os.geteuid()==0 and len(sys.argv)==2 and sys.argv[1] in MODES)
        for directory in (REPO,REPO/".git",LIB,SBIN):
            for path in (directory,*directory.parents):
                meta=path.lstat()
                require(stat.S_ISDIR(meta.st_mode) and meta.st_uid==0 and not meta.st_mode&0o022)
        for path in (LIB.glob("*.py")):
            meta=path.lstat()
            require(stat.S_ISREG(meta.st_mode) and meta.st_uid==0 and not meta.st_mode&0o022)
        sys.path.insert(0,str(LIB))
        path=SBIN/"shadowops-identity-atlas-lifecycle-prepare"
        meta=path.lstat()
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid==0 and stat.S_IMODE(meta.st_mode)==0o755)
        loader=importlib.machinery.SourceFileLoader("lifecycle_prepare",str(path))
        helper=importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name,loader))
        loader.exec_module(helper)
        reader=helper.git("rev-parse","--verify","HEAD").decode("ascii").strip()
        require(re.fullmatch(r"[a-f0-9]{40}",reader))
        fingerprint=verify_policy(helper,reader)
        from identity_staging_atlas_lock import exclusive
        from shared_a1_host_guard import verify_shared_a1_containers
        phase="locked"
        with exclusive(STATE):
            host=Host(helper,reader,fingerprint)
            require(host.policy_ready())
            verify_shared_a1_containers()
            phase=sys.argv[1]
            release=cutover(phase,reader,fingerprint,host=host)
            require(host.policy_ready())
            verify_shared_a1_containers()
            print("IDENTITY_LIFECYCLE_ACTIVATION_OK mode="+phase+" reader_sha="+reader+
                  " source_sha="+release["source_sha"]+" digest="+release["digest"])
        return 0
    except Exception:
        print("IDENTITY_LIFECYCLE_ACTIVATION_BLOCKED phase="+phase,file=sys.stderr)
        return 1


if __name__=="__main__":raise SystemExit(main())
