#!/usr/bin/env python3
"""Create only dedicated Snooker Pages project and fail-closed policy, never DNS/deploy."""
from __future__ import annotations

import os
import sys

import project_pages_provision as shared
import snooker_pages_readiness as readiness

class ProvisionError(ValueError):
    pass


safe_provider_code = shared.safe_provider_code


class Client(readiness.CloudflareClient):
    def write(self, method, path, value):
        project_root = "/accounts/" + self.account + "/pages/projects"
        if (method, path) not in {("POST", project_root), ("PATCH", project_root + "/" + readiness.PROJECT)}:
            raise ProvisionError("Only the dedicated Snooker project may be written")
        if method == "POST" and value != {"name": readiness.PROJECT, "production_branch": "main"}:
            raise ProvisionError("Refusing noncanonical Pages project creation")
        if method == "PATCH":
            if not isinstance(value, dict) or set(value) != {"deployment_configs"}:
                raise ProvisionError("Only fail-closed Pages policy may be configured")
            configs = value["deployment_configs"]
            if not isinstance(configs, dict) or set(configs) != {"production", "preview"}:
                raise ProvisionError("Both Pages modes are required")
            for cfg in configs.values():
                if not isinstance(cfg, dict) or set(cfg) != {"fail_open", "compatibility_flags"}:
                    raise ProvisionError("Invalid Pages policy")
                flags = cfg["compatibility_flags"]
                if (cfg["fail_open"] is not False or not isinstance(flags, list)
                        or any(not isinstance(flag, str) for flag in flags)
                        or "global_fetch_strictly_public" not in flags
                        or "global_fetch_private_origin" in flags):
                    raise ProvisionError("Refusing noncanonical Pages policy")
        return shared.write_authorized(api=readiness.API, token=self._token,
                                       method=method, path=path, value=value,
                                       error=ProvisionError)


def ensure(client):
    return shared.ensure(client, project_name=readiness.PROJECT,
                         inspect=readiness.inspect, error=ProvisionError)


def main():
    if sys.argv[1:] != ["project"]:
        print("Usage: snooker_pages_provision.py project", file=sys.stderr)
        return 2
    try:
        result = ensure(Client(os.environ))
    except (readiness.InventoryError, ProvisionError) as exc:
        print("SNOOKER_PAGES_PROVISION_BLOCKED " + str(exc), file=sys.stderr)
        return 1
    print("SNOOKER_PAGES_PRIVATE_PROJECT " + " ".join(f"{k}={v}" for k, v in result.items()))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
