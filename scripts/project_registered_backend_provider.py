"""Registered backend Cloudflare resource transaction (no CLI or live workflow).

The trusted controller must hold its project/global provider lock and supply a
fresh admission fence and durable, previously verified tunnel receipt. A name
match alone never grants authority. An ambiguous create without a receipt
blocks recovery; no deletion, adoption, or replacement of a foreign resource.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlencode, urlsplit
import urllib.request
import urllib.error

import project_onboarding as onboarding
import project_registered_backend as backend
import project_registered_backend_journal as journal
from shadowops_tls_policy import require_flat_hostname, validate_tunnel_ingress, ZONE

HEX = re.compile(r"[a-f0-9]{32}\Z")
UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\Z")
API = "https://api.cloudflare.com/client/v4"
# Keep the private readiness and release endpoints on loopback. The API itself
# independently verifies method, path, HMAC and live player authorization.
ROUTES = {"tactics": r"^/api/tactics/runs(/run-[0-9a-f]{64}/(actions|bootstrap))?$",
          "tactical": r"^/api/save$"}
LIMIT = 2_000_000


class ProviderBlocked(ValueError):
    pass

class ProviderHTTPBlocked(ProviderBlocked):
    def __init__(self,status):
        self.status=status if type(status) is int and 400<=status<=599 else 0
        super().__init__("provider HTTP request blocked; inspect before retry")


def require(condition, reason):
    if not condition:
        raise ProviderBlocked(reason)


class Client:
    """Bounded Cloudflare JSON transport, no redirects and no retry on writes."""
    def __init__(self, account, token, *, opener=None):
        require(isinstance(account, str) and HEX.fullmatch(account)
                and isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9_.-]{20,255}", token),
                "invalid provider configuration")
        self.account = account
        self._token = token
        self._opener = opener or urllib.request.build_opener(
            urllib.request.ProxyHandler({}), backend.NoRedirect())

    def call(self, method, path, payload=None):
        require(method in ("GET", "POST", "PUT") and path.startswith("/")
                and not path.startswith("//") and "#" not in path, "invalid provider request")
        try:
            request = urllib.request.Request(API + path, method=method,
                data=None if payload is None else json.dumps(payload).encode(),
                headers={"Authorization": "Bearer " + self._token,
                         "Content-Type": "application/json", "Accept": "application/json"})
            with self._opener.open(request, timeout=30) as reply:
                raw = reply.read(LIMIT + 1)
                require(200 <= reply.status < 300 and len(raw) <= LIMIT, "provider response unavailable")
                result = json.loads(raw)
            require(isinstance(result, dict) and result.get("success") is True
                    and "result" in result, "provider response rejected")
            return result
        except ProviderBlocked:
            raise
        except urllib.error.HTTPError as error:
            status=error.code
            error.close()
            raise ProviderHTTPBlocked(status) from None
        except Exception:
            # Never include URL, provider body, headers, token, or exception text.
            raise ProviderBlocked("provider request failed; inspect before retry") from None


def collection(client, path, filters):
    """Prove completeness of this exact filtered collection or refuse."""
    result = client.call("GET", path + "?" + urlencode({**filters, "page": 1, "per_page": 100}))
    rows, info = result.get("result"), result.get("result_info")
    require(isinstance(rows, list) and all(isinstance(row, dict) for row in rows)
            and isinstance(info, dict) and len(rows) <= 100
            and type(info.get("page")) is int and info["page"] == 1
            and type(info.get("count")) is int and info["count"] == len(rows),
            "provider collection incomplete")
    # Filtered total_count may be unreliable in some providers; refuse a
    # possibly truncated page, rather than silently treating it as absence.
    total, pages = info.get("total_count"), info.get("total_pages")
    require((type(total) is int and total == len(rows))
            or (type(pages) is int and pages in (0, 1) and len(rows) < 100),
            "provider collection completeness unverified")
    require(total is None or total == len(rows), "provider collection incomplete")
    require(pages is None or pages in (0, 1), "provider collection incomplete")
    return rows


class Tunnel:
    def __init__(self, project, client, *, root=onboarding.ROOT):
        spec = backend.target(project, root)
        self.project, self.client = project, client
        require(isinstance(client.account, str) and HEX.fullmatch(client.account), "invalid account")
        self.name = spec["service"]
        self.host = urlsplit(spec["origin"]).hostname
        require_flat_hostname(self.host)
        route = ROUTES.get(spec["audience"])
        require(route is not None, "no reviewed backend ingress routes")
        self.ingress = [{"hostname": self.host, "path": route, "service": "http://api:8080"},
                        {"service": "http_status:404"}]
        validate_tunnel_ingress(self.ingress)
        self.config = {"ingress": self.ingress, "warp-routing": {"enabled": False}}
        self.tunnels = "/accounts/" + client.account + "/cfd_tunnel"
        self.comment = "shadowops-infra registered backend " + project + " staging"

    def zone(self):
        rows = collection(self.client, "/zones", {"name": ZONE, "account.id": self.client.account})
        require(len(rows) == 1, "staging zone ownership unverified")
        row = rows[0]
        require(row.get("name") == ZONE and row.get("status") == "active"
                and isinstance(row.get("account"), dict) and row["account"].get("id") == self.client.account
                and isinstance(row.get("id"), str) and HEX.fullmatch(row["id"]), "staging zone ownership unverified")
        return row["id"]

    def _tunnel_rows(self):
        rows = collection(self.client, self.tunnels, {"name": self.name, "is_deleted": "false"})
        require(len(rows) <= 1, "ambiguous backend tunnel")
        return rows

    def resolve_owned(self, digest):
        """Recover the private provider ID only from verified hash evidence."""
        if digest is None:
            self.tunnel()
            return None
        require(isinstance(digest,str) and journal.HEX.fullmatch(digest), "invalid tunnel receipt")
        rows=self._tunnel_rows()
        require(len(rows)==1 and journal.valid_id("tunnel",rows[0].get("id"))
                and journal.resource_hash(self.project,"tunnel",rows[0]["id"])==digest,
                "tunnel receipt does not match provider inventory")
        owned=rows[0]["id"]
        self.tunnel(owned)
        return owned

    def tunnel(self, owned=None):
        rows=self._tunnel_rows()
        if not rows:
            require(owned is None, "previously recorded tunnel missing")
            return None
        row = rows[0]
        require(isinstance(owned, str) and UUID.fullmatch(owned)
                and row.get("id") == owned and row.get("name") == self.name
                and row.get("deleted_at") is None and row.get("config_src") == "cloudflare",
                "existing tunnel is not proven owned")
        return row

    def dns(self, zone, owned=None):
        rows = collection(self.client, "/zones/" + zone + "/dns_records", {"name": self.host})
        require(len(rows) <= 1, "ambiguous backend DNS")
        if not rows:
            return "absent"
        row = rows[0]
        require(isinstance(owned, str) and UUID.fullmatch(owned)
                and row.get("name") == self.host and row.get("type") == "CNAME"
                and row.get("content") == owned + ".cfargotunnel.com"
                and row.get("proxied") is True and row.get("comment") == self.comment,
                "existing DNS is not proven owned")
        return "converged"

    def configuration(self, owned):
        value = self.client.call("GET", self.tunnels + "/" + owned + "/configurations")["result"]
        require(isinstance(value, dict) and value.get("tunnel_id") == owned
                and value.get("source") == "cloudflare" and type(value.get("version")) is int,
                "tunnel configuration ownership unverified")
        config = value.get("config")
        if config == self.config:
            return "converged"
        # A newly created, remotely managed tunnel can have an explicit null
        # configuration at version zero. Missing config or a positive version
        # never qualifies. prepare() still independently proves inactivity,
        # no connections, no DNS, exact owner receipt and revision fences.
        require(value["version"] == 0 and "config" in value
                and config in (None, {}, {"ingress": []},
                    {"ingress": [], "warp-routing": {"enabled": False}}),
                "existing tunnel configuration differs")
        return "empty"

    def inspect(self, owned=None):
        zone = self.zone()
        current = self.tunnel(owned)
        dns = self.dns(zone, owned)
        config = self.configuration(owned) if current else "absent"
        require(config == "converged" or dns == "absent", "DNS precedes verified tunnel configuration")
        return {"project": self.project, "environment": "staging", "tunnel": config,
                "dns": dns, "writes": 0, "publication_authorized": False}

    def read_token(self, owned):
        """Read exact existing configured tunnel only; no create or configure."""
        require(isinstance(owned,str) and UUID.fullmatch(owned),"existing tunnel ownership required")
        state=self.inspect(owned)
        require(state["tunnel"]=="converged" and state["dns"]=="absent","existing tunnel not prepared")
        token=self.client.call("GET",self.tunnels+"/"+owned+"/token")["result"]
        require(isinstance(token,str) and re.fullmatch(r"[A-Za-z0-9._+/=-]{20,4096}",token),"tunnel token unavailable")
        return token

    def prepare(self, owned, *, fence, record):
        """Create only an absent tunnel, record its ID before continuing.

        The caller must persist the receipt durably and fence exact source,
        Infra, Identity custody and capacity before each provider mutation.
        No DNS is created here, no live connector or application is started.
        """
        fence()
        prior = self.inspect(owned)
        if prior["tunnel"] == "absent":
            fence()
            require(self.inspect()["tunnel"] == "absent", "tunnel appeared during admission")
            response = self.client.call("POST", self.tunnels,
                                       {"name": self.name, "config_src": "cloudflare"})["result"]
            require(isinstance(response, dict) and isinstance(response.get("id"), str)
                    and UUID.fullmatch(response["id"]) and response.get("name") == self.name
                    and response.get("config_src") == "cloudflare", "tunnel create result unverified")
            owned = response["id"]
            # Never move to the next write or fetch a token if persistence fails.
            record(owned)
        row = self.tunnel(owned)
        config = self.configuration(owned)
        if config == "empty":
            require(row.get("status") == "inactive" and row.get("connections") == [],
                    "refusing to configure an active tunnel")
            fence()
            row = self.tunnel(owned)
            require(row.get("status") == "inactive" and row.get("connections") == []
                    and self.configuration(owned) == "empty"
                    and self.dns(self.zone(), owned) == "absent", "tunnel changed during admission")
            self.client.call("PUT", self.tunnels + "/" + owned + "/configurations", {"config": self.config})
        fence()
        require(self.inspect(owned)["tunnel"] == "converged", "tunnel configuration readback unverified")
        token = self.client.call("GET", self.tunnels + "/" + owned + "/token")["result"]
        require(isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9._+/=-]{20,4096}", token),
                "tunnel token unavailable")
        # Private return to the controller's Vault custody, never a public receipt.
        return owned, token


class Vault:
    """Create-only runtime custody in the existing adopted host's staging Vault.

    No API to update or delete existing credentials. An exact durable private
    receipt and tags are mandatory before reading the selected secret.
    """
    def __init__(self, project, sdk, config, *, root=onboarding.ROOT):
        from chronicles_api_provision import resolve_vault
        from oci_control_plane import resolve_existing_host, DEFAULT_REGION
        require(config.get("region") == DEFAULT_REGION, "unexpected OCI region")
        self.project, self.sdk, self.root = project, sdk, root
        self.spec = backend.target(project, root)
        try:
            compartment, _ = resolve_existing_host(sdk, config)
            self.vault, self.key, self.compartment = resolve_vault(sdk, config, compartment)
            require(self.compartment == compartment, "staging Vault compartment mismatch")
            self.client = sdk.vault.VaultsClient(config)
            self.reader = sdk.secrets.SecretsClient(config)
        except Exception:
            raise ProviderBlocked("staging Vault ownership unverified") from None
        self.tags = {"application": project, "environment": "staging", "managed-by": "shadowops-infra"}

    def _rows(self):
        try:
            rows = self.sdk.pagination.list_call_get_all_results(
                self.client.list_secrets, self.compartment, vault_id=self.vault,
                name=self.spec["vault_secret"]).data
        except Exception:
            raise ProviderBlocked("Vault inventory unavailable") from None
        require(isinstance(rows, list) and len(rows) <= 1, "ambiguous runtime Vault secret")
        return rows

    def resolve_owned(self,digest):
        if digest is None:
            self._row()
            return None
        require(isinstance(digest,str) and journal.HEX.fullmatch(digest), "invalid runtime custody receipt")
        rows=self._rows()
        require(len(rows)==1 and journal.valid_id("vault",getattr(rows[0],"id",None))
                and journal.resource_hash(self.project,"vault",rows[0].id)==digest,
                "runtime custody receipt does not match provider inventory")
        owned=rows[0].id
        self._row(owned)
        return owned

    def _row(self, owned=None):
        rows=self._rows()
        if not rows:
            require(owned is None, "recorded runtime secret missing")
            return None
        row = rows[0]
        require(isinstance(owned, str) and owned.startswith("ocid1.vaultsecret.")
                and row.id == owned and row.secret_name == self.spec["vault_secret"]
                and row.vault_id == self.vault and row.compartment_id == self.compartment
                and row.key_id == self.key and row.lifecycle_state == "ACTIVE"
                and row.freeform_tags == self.tags, "runtime Vault secret not proven owned")
        return row

    def inspect(self, owned=None):
        return {"project": self.project, "environment": "staging",
                "runtime_custody": "owned-metadata" if self._row(owned) else "absent",
                "writes": 0, "publication_authorized": False}

    def read_exact(self, owned, bundle, *, fence):
        """Strictly read-only comparison; cannot create or change custody."""
        import base64
        import hmac
        require(isinstance(owned,str),"runtime custody ownership missing")
        backend.runtime_env(self.project,bundle,root=self.root)
        payload=json.dumps(bundle,sort_keys=True,separators=(",",":")).encode()
        fence();self._row(owned)
        try:
            observed=self.reader.get_secret_bundle_by_name(secret_name=self.spec["vault_secret"],vault_id=self.vault,stage="CURRENT").data
            require(observed.secret_id==owned,"runtime custody identity mismatch")
            encoded=observed.secret_bundle_content.content
            require(isinstance(encoded,str) and len(encoded)<=22000,"runtime custody readback invalid")
            require(hmac.compare_digest(base64.b64decode(encoded,validate=True),payload),"runtime custody bytes differ")
        except ProviderBlocked:raise
        except Exception:raise ProviderBlocked("runtime custody readback unverified") from None
        self._row(owned);fence()
        return True

    def ensure(self, owned, bundle, *, fence, record, request_id):
        import base64
        import hashlib
        import hmac
        # The installed host consumes exactly this contract. Do not start a
        # provider mutation with invalid Mongo, Identity or tunnel material.
        backend.runtime_env(self.project, bundle, root=self.root)
        require(isinstance(request_id, str) and re.fullmatch(r"[a-z0-9]{1,64}", request_id),
                "invalid custody request")
        payload = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode()
        require(len(payload) <= 16384, "runtime bundle too large")
        fence()
        if self._row(owned) is None:
            fence()
            require(self._row() is None, "runtime secret appeared during admission")
            try:
                content = self.sdk.vault.models.Base64SecretContentDetails(
                    content_type="BASE64", stage="CURRENT", content=base64.b64encode(payload).decode("ascii"))
                details = self.sdk.vault.models.CreateSecretDetails(
                    compartment_id=self.compartment, vault_id=self.vault, key_id=self.key,
                    secret_name=self.spec["vault_secret"], description="ShadowOps registered staging backend runtime.",
                    freeform_tags=self.tags, secret_content=content)
                retry = hashlib.sha256(("shadowops-registered-vault-v1:" + self.project + ":" + request_id).encode()).hexdigest()
                created = self.sdk.vault.VaultsClientCompositeOperations(self.client).create_secret_and_wait_for_state(
                    details, wait_for_states=["ACTIVE"], waiter_kwargs={"max_interval_seconds": 5, "max_wait_seconds": 300},
                    operation_kwargs={"opc_retry_token": retry, "retry_strategy": self.sdk.retry.NoneRetryStrategy()}).data
            except Exception:
                raise ProviderBlocked("runtime custody creation unverified; inspect before retry") from None
            require(isinstance(created.id, str) and created.id.startswith("ocid1.vaultsecret."),
                    "runtime custody create result unverified")
            owned = created.id
            record(owned)
        fence()
        self._row(owned)
        try:
            observed = self.reader.get_secret_bundle_by_name(
                secret_name=self.spec["vault_secret"], vault_id=self.vault, stage="CURRENT").data
            require(observed.secret_id == owned, "runtime custody identity mismatch")
            encoded = observed.secret_bundle_content.content
            require(isinstance(encoded, str) and len(encoded) <= 22000, "runtime custody readback invalid")
            raw = base64.b64decode(encoded, validate=True)
            require(hmac.compare_digest(raw, payload), "runtime custody bytes differ")
        except ProviderBlocked:
            raise
        except Exception:
            raise ProviderBlocked("runtime custody readback unverified") from None
        fence()
        self._row(owned)
        return owned
