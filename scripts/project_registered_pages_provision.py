"""Scoped project-only reconciliation for registered staging applications.

The protected workflow independently authorizes execution; the reviewed digest
and dispatch context are fences, not authorization. DNS, domain assignment,
credentials and deployment are excluded.
"""
import hmac
import json
import os
import sys
import project_release_admission as admission
import project_onboarding as onboarding
import project_pages_inventory as pages
import project_pages_provision as provision


class ProvisionError(ValueError):
    pass


ABSENT = ("absent", "absent", "absent")
EMPTY = ("present", "absent", "absent")
OWNED = ("present", "present", "present")


def _states(inventory):
    return tuple(inventory[key] for key in ("project", "domain", "dns"))


def _target(project, root):
    descriptor = onboarding.catalog(root).get(project)
    if (descriptor is None or descriptor.get("release", {}).get("profile") != "protected-web-v1"
            or project == "tactical-shadowops"):
        raise ProvisionError("No eligible registered staging project")
    frontend = descriptor["frontend"]
    return frontend["project"], frontend["hostname"]


def _locked_target(project, root):
    """Pages project, deny-all holding and domain only; publication keeps _target."""
    descriptor = onboarding.catalog(root).get(project)
    if (descriptor is None or not onboarding.locked_domain_eligible(descriptor)
            or project == "tactical-shadowops"):
        raise ProvisionError("No eligible registered staging project")
    frontend = descriptor["frontend"]
    return frontend["project"], frontend["hostname"]


class Client(pages.CloudflareClient):
    """Fixed scope, with a fresh ownership/policy check before each mutation."""
    def __init__(self, env, project, *, root=onboarding.ROOT):
        self.project_name, self.hostname = _locked_target(project, root)
        super().__init__(env)
        self.collection = "/accounts/" + self.account + "/pages/projects"
        self.path = self.collection + "/" + self.project_name
        self.initial_state = None
        self.created = False
        self.reviewed_policy = None
        self.reviewed_settings = None

    def snapshot(self):
        return pages._inspect(self, project_name=self.project_name, hostname=self.hostname)

    def inspect(self):
        inventory, snapshot = self.snapshot()
        state = _states(inventory)
        if self.initial_state == EMPTY:
            pages.require_empty_deployments(self, project_name=self.project_name, snapshot=snapshot)
        allowed = ((ABSENT, EMPTY) if self.initial_state == ABSENT and self.created
                   else (self.initial_state,))
        if self.initial_state not in (ABSENT, EMPTY, OWNED) or state not in allowed:
            raise ProvisionError("Registered Pages ownership changed")
        return inventory

    def write(self, method, path, value):
        if method == "POST" and path == self.collection:
            if (self.initial_state != ABSENT or self.created
                    or value != {"name": self.project_name, "production_branch": "main"}):
                raise ProvisionError("Unreviewed Pages creation")
            inventory, _ = self.snapshot()
            if _states(inventory) != ABSENT:
                raise ProvisionError("Pages creation ownership changed")
            result = provision.write_authorized(api=pages.API, token=self._token,
                method=method, path=path, value=value, error=ProvisionError)
            if not isinstance(result, dict) or result.get("name") != self.project_name:
                raise ProvisionError("Pages creation returned foreign identity")
            self.created = True
            return result
        if method == "PATCH" and path == self.path:
            inventory, snapshot = self.snapshot()
            state = _states(inventory)
            if self.initial_state == EMPTY:
                pages.require_empty_deployments(self, project_name=self.project_name, snapshot=snapshot)
            if not ((self.initial_state == OWNED and state == OWNED)
                    or (self.initial_state == EMPTY and state == EMPTY)
                    or (self.initial_state == ABSENT and self.created and state == EMPTY)):
                raise ProvisionError("Pages policy ownership changed")
            settings, drift = provision.policy_settings(snapshot, error=ProvisionError)
            if self.initial_state in (EMPTY, OWNED) and (
                    self.reviewed_policy != onboarding.pages_policy_observation(snapshot)
                    or self.reviewed_settings != settings):
                raise ProvisionError("Pages policy differs from reviewed plan")
            if not drift or value != {"deployment_configs": settings}:
                raise ProvisionError("Pages policy changed since calculation")
            return provision.write_authorized(api=pages.API, token=self._token,
                method=method, path=path, value=value, error=ProvisionError)
        raise ProvisionError("Unapproved registered Pages mutation")


def reconcile(project, *, env, expected_status, expected_digest, root=onboarding.ROOT):
    """Re-observe and reconcile the reviewed project-only intent.

    An interrupted empty project requires a fresh reviewed plan and a fresh
    proof that neither preview nor production deployments exist.
    """
    if expected_status not in ("review-first-activation", "review-policy-repair", "converged",
                                "review-empty-policy-repair", "empty-converged"):
        raise ProvisionError("Explicit supported review status required")
    if not isinstance(expected_digest, str) or not admission.DIGEST.fullmatch(expected_digest):
        raise ProvisionError("Explicit reviewed plan digest required")
    client = Client(env, project, root=root)
    plan = onboarding.pages_provision_plan(project, client=client, root=root)
    if (plan["status"] != expected_status
            or not hmac.compare_digest(plan.get("review_digest", ""), expected_digest)):
        raise ProvisionError("Registered Pages plan changed since review")
    client.initial_state = _states(plan["inventory"])
    client.reviewed_policy = plan.get("observed_deployment_configs")
    client.reviewed_settings = plan.get("desired_deployment_configs")
    if expected_status in ("converged", "empty-converged"):
        # No writes or reconciliation of a project whose reviewed state is clean.
        return {"project": client.project_name, "status": "converged",
                "deployed": "false", "publication_authorized": False,
                "review_digest": expected_digest}
    receipt = provision.ensure(client, project_name=client.project_name,
                               inspect=lambda active: active.inspect(), error=ProvisionError)
    return {**receipt, "status": "project-policy-reconciled",
            "publication_authorized": False, "review_digest": expected_digest}


def reconcile_empty(project, *, read_env, write_env, root=onboarding.ROOT, fresh_only=False):
    """Reconcile only an absent or proven-empty registered Pages project.

    Reuse the same digest and ownership fences as the reviewed operator. A
    partial or occupied project never gains automatic repair authority.
    """
    reader = Client(read_env, project, root=root)
    plan = onboarding.pages_provision_plan(project, client=reader, root=root)
    if fresh_only:
        descriptor = onboarding.catalog(root).get(project)
        if not descriptor or descriptor.get("staging_domain") != onboarding.LOCKED_DOMAIN:
            raise ProvisionError("Fresh reconciliation requires locked-only profile")
    allowed = ({"review-first-activation"} if fresh_only else
               {"review-first-activation", "review-empty-policy-repair", "empty-converged"})
    if plan.get("status") not in allowed:
        raise ProvisionError("Automatic reconciliation requires an absent or empty project")
    if read_env.get("CLOUDFLARE_ACCOUNT_ID") != write_env.get("CLOUDFLARE_ACCOUNT_ID"):
        raise ProvisionError("Inventory and mutation accounts differ")
    if (not read_env.get("CLOUDFLARE_API_TOKEN") or not write_env.get("CLOUDFLARE_API_TOKEN")
            or read_env["CLOUDFLARE_API_TOKEN"] == write_env["CLOUDFLARE_API_TOKEN"]):
        raise ProvisionError("Separate inventory and mutation credentials required")
    return reconcile(project, env=write_env, expected_status=plan["status"],
                     expected_digest=plan.get("review_digest", ""), root=root)


CONFIRM = "RECONCILE_REGISTERED_STAGING_PAGES"


def main(argv, *, environ=None):
    """Fixed workflow entry point; no implicit approval or credential fallback."""
    env = os.environ if environ is None else environ
    if not ((len(argv) == 4 and argv[0] == "apply") or (len(argv) == 2 and argv[0] in ("reconcile-empty", "reconcile-empty-locked"))):
        print("Usage: apply PROJECT REVIEW_STATUS REVIEW_DIGEST | reconcile-empty PROJECT", file=sys.stderr)
        return 2
    expected = {"GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_REPOSITORY": "evilsysadmin/shadowops-infra",
                "GITHUB_REF": "refs/heads/main",
                "REGISTERED_PAGES_APPLY_ENABLED": "enabled",
                "REGISTERED_PAGES_CONFIRM": CONFIRM}
    if any(env.get(key) != value for key, value in expected.items()):
        print("REGISTERED_PAGES_APPLY_BLOCKED context", file=sys.stderr)
        return 1
    try:
        write_env = {
            "CLOUDFLARE_ACCOUNT_ID": env.get("CLOUDFLARE_ACCOUNT_ID", ""),
            "CLOUDFLARE_API_TOKEN": env.get("CLOUDFLARE_API_TOKEN", ""),
        }
        if argv[0] == "apply":
            receipt = reconcile(argv[1], env=write_env, expected_status=argv[2], expected_digest=argv[3])
        else:
            read_env = {"CLOUDFLARE_ACCOUNT_ID": write_env["CLOUDFLARE_ACCOUNT_ID"],
                        "CLOUDFLARE_API_TOKEN": env.get("CLOUDFLARE_INVENTORY_READ_TOKEN", "")}
            if argv[0] == "reconcile-empty-locked":
                locked = {"GITHUB_ACTOR": "evilsysadmin", "GITHUB_RUN_ATTEMPT": "1",
                          "REGISTERED_LOCKED_MODE": "enabled"}
                if any(env.get(k) != v for k, v in locked.items()):
                    raise ProvisionError("Combined locked onboarding context required")
                receipt = reconcile_empty(argv[1], read_env=read_env, write_env=write_env, fresh_only=True)
            else:
                receipt = reconcile_empty(argv[1], read_env=read_env, write_env=write_env)
    except (ValueError, OSError):
        print("REGISTERED_PAGES_APPLY_BLOCKED reconciliation; inspect before retry", file=sys.stderr)
        return 1
    print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
