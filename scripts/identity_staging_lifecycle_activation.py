"""Pure staged writer configuration and no-legacy-after-enable transition gate.

No provider access or host mutation. A trusted root operator holds the
common Identity lock, proves custody and fresh backups, and owns the
durable one-way enable marker and checked release transition.
"""
from copy import deepcopy
from pathlib import Path

from identity_staging_lifecycle_candidate_bundle import require
from identity_staging_lifecycle_host_candidate import derive
from identity_staging_lifecycle_writer_bundle import validate_writer, private_writer_uri
from identity_staging_atlas import _connection
from identity_staging_atlas_activation import activate_consumer
from project_registered_identity_transition import ReleasePolicy, CONFIG_ROOT, RegisteredCheckpoint
from identity_staging_atlas_transition import AtlasTransitionBlocked

WRITER_CONFIG=str(CONFIG_ROOT/"atlas-lifecycle-v3-writer-service.json")
ENABLED_CONFIG=str(CONFIG_ROOT/"atlas-lifecycle-v3-enabled-service.json")
PHASES={"scope":WRITER_CONFIG,"enable":ENABLED_CONFIG}


def derive_configs(active,prior_candidate,backup_config,candidate,writer,reader,fingerprint):
    """Prove the old candidate is exactly derived; add only private writer URI."""
    service,backup=derive(active,candidate,reader,fingerprint)
    require(service==prior_candidate and backup==backup_config)
    host,runtime=_connection(active["mongo_uri"])
    inventory_host,inventory=_connection(active["admin_inventory_mongo_uri"])
    require(host==inventory_host and runtime!=inventory)
    target={"project_id":candidate["project_id"],"host":host,"cluster":candidate["cluster"]}
    validate_writer(writer,target,candidate,{runtime,inventory})
    scoped=deepcopy(service)
    scoped["admin_lifecycle_mongo_uri"]=private_writer_uri(writer)
    scoped["admin_lifecycle_enabled"]=False
    enabled=deepcopy(scoped)
    enabled["admin_lifecycle_enabled"]=True
    require(scoped.get("mongo_privilege_mode","")=="" and scoped["mongo_ca_pem"]=="")
    return scoped,enabled


class LifecyclePolicy(ReleasePolicy):
    """Recognize only two fixed staging mounts and the same reviewed image."""
    def __init__(self,phase,*,root=None):
        require(phase in PHASES)
        kwargs={} if root is None else {"root":root}
        super().__init__("shadowops-black-protocol",**kwargs)
        self.phase=phase
        self._legacy_paths=frozenset(self._registered_paths)
        self._registered_paths.update({path:Path(path) for path in PHASES.values()})
        self.candidate_config=PHASES[phase]

    def check_pair(self,previous,candidate):
        self.check_release(previous)
        self.check_release(candidate)
        expected_previous=previous["config"] in self._legacy_paths if self.phase=="scope" else previous["config"]==WRITER_CONFIG
        if not (expected_previous and candidate["config"]==self.candidate_config
                and previous["source_sha"]==candidate["source_sha"] and previous["digest"]==candidate["digest"]):
            raise AtlasTransitionBlocked("Unreviewed lifecycle phase or release")

    def activate_lifecycle(self,previous,candidate,*,active,wanted,vault_service,journal,
                           backed_up,enabled_before,mark_enabled,backup_timer_ready,**callbacks):
        """Two separate validated transitions: scope, then expose writer.

        Caller supplies a read-only durable marker observation, writes that
        marker before the first attempt to expose writer, and proves v3
        backup scheduling. Rollback of enable is only to the scoped
        writer-disabled config; after marker creation a legacy rollback or
        fresh legacy scope transition is forbidden.
        """
        self.check_pair(previous,candidate)
        if not isinstance(journal,RegisteredCheckpoint) or journal.policy is not self:
            raise AtlasTransitionBlocked("Lifecycle checkpoint required")
        if self.phase=="scope":
            require(enabled_before() is False and wanted.get("admin_lifecycle_enabled") is False
                    and wanted.get("admin_lifecycle_mongo_uri") and wanted.get("mongo_privilege_mode","")=="" 
                    and active.get("mongo_privilege_mode")=="database-scoped"
                    and not active.get("admin_lifecycle_enabled") and not active.get("admin_lifecycle_mongo_uri"))
            db_fields={"mongo_uri","admin_inventory_mongo_uri","mongo_privilege_mode","admin_lifecycle_enabled","admin_lifecycle_mongo_uri"}
            require({k:v for k,v in active.items() if k not in db_fields}
                    =={k:v for k,v in wanted.items() if k not in db_fields})
            pairs=[_connection(wanted[key]) for key in ("mongo_uri","admin_inventory_mongo_uri","admin_lifecycle_mongo_uri")]
            require(len({host for host,_ in pairs})==1 and len({user for _,user in pairs})==3)
        else:
            require(active.get("admin_lifecycle_enabled") is False
                    and wanted=={**active,"admin_lifecycle_enabled":True}
                    and active.get("mongo_privilege_mode","")=="" and active.get("admin_lifecycle_mongo_uri"))
        require(self.consumer.callbacks_for(active)==self.consumer.callbacks_for(wanted))
        require(backed_up() is True)

        def guard(old,new,*,journal,activate,verify):
            require(backed_up() is True)
            if self.phase=="scope":
                require(enabled_before() is False)
            else:
                require(backup_timer_ready() is True)
                mark_enabled()
                require(enabled_before() is True and backup_timer_ready() is True and backed_up() is True)
            return self.guarded_release(old,new,journal=journal,activate=activate,verify=verify)

        def derive_exact(observed,supplied):
            # Private wanted material is derived by the root adapter using
            # exact candidate and writer Vault bundles, not a workflow flag.
            require(observed==active and supplied==vault_service)
            return deepcopy(wanted)
        return activate_consumer(previous,candidate,active=active,vault_service=vault_service,journal=journal,
            check_pair=self.check_pair,candidate_config=derive_exact,callbacks_for=self.consumer.callbacks_for,
            validate_compose=self.validate_compose,guarded_release=guard,
            restore_ready=backed_up,**callbacks)
