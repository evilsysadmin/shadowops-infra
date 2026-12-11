#!/usr/bin/env python3
"""Create only the empty Bridge Squad Pages project with fail-closed policies.

Authorised one-time Infra change: does not attach custom hostname, publish a
Worker, bind Identity credentials, or deploy game bytes.
"""
from __future__ import annotations

import os
import sys

import project_pages_provision as shared

import bridgesquad_pages_readiness as readiness

class ProvisionError(ValueError):
    pass


safe_provider_code = shared.safe_provider_code


class Client(readiness.CloudflareClient):
    def write(self, method, path, value):
        project_root = "/accounts/" + self.account + "/pages/projects"
        exact_project = project_root + "/" + readiness.PROJECT
        if ((method, path) not in {("POST", project_root), ("PATCH", exact_project)}
                or not isinstance(value, dict)):
            raise ProvisionError("Only the dedicated Bridge Squad project may be written")
        if method == "POST":
            if value != {"name": readiness.PROJECT, "production_branch": "main"}:
                raise ProvisionError("Refusing noncanonical Pages project creation")
        else:
            configs = value.get("deployment_configs")
            if set(value) != {"deployment_configs"} or not isinstance(configs, dict) \
                    or set(configs) != {"production", "preview"}:
                raise ProvisionError("Only both fail-closed Pages modes may be configured")
            for config in configs.values():
                if not isinstance(config, dict) or set(config) != {"fail_open", "compatibility_flags"} \
                        or config["fail_open"] is not False \
                        or not isinstance(config["compatibility_flags"], list) \
                        or "global_fetch_strictly_public" not in config["compatibility_flags"] \
                        or "global_fetch_private_origin" in config["compatibility_flags"]:
                    raise ProvisionError("Refusing noncanonical Pages policy")
        return shared.write_authorized(api=readiness.API, token=self._token,
                                       method=method, path=path, value=value,
                                       error=ProvisionError)

def ensure(client):
    return shared.ensure(client, project_name=readiness.PROJECT,
                         inspect=readiness.inspect, error=ProvisionError)

def main():
    if sys.argv[1:] != ["project"]:
        print("Usage: bridgesquad_pages_provision.py project", file=sys.stderr)
        return 2
    try:
        result = ensure(Client(os.environ))
    except (readiness.InventoryError, ProvisionError) as exc:
        print("BRIDGESQUAD_PAGES_PROVISION_BLOCKED " + str(exc), file=sys.stderr)
        return 1
    print("BRIDGESQUAD_PAGES_PRIVATE_PROJECT " + " ".join(f"{k}={v}" for k, v in result.items()))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
