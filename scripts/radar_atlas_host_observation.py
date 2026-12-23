"""Fixed read-only host observation for Radar Atlas activation.

No root installation, Docker writes, credentials or service changes.
"""
from html.parser import HTMLParser
import json
import re
import subprocess

from radar_atlas_activation import ORIGINS, ActivationBlocked
from radar_atlas_release_pair import SHA, observe_release
from identity_staging_atlas_transition import PROJECT
from identity_staging_atlas_bridgesquad_release import observe_release as observe_bridge

from identity_staging_atlas_pawn_action_release import observe_release as observe_pawn

HOST = "https://id-staging.shadowops.dpdns.org"
CONTAINER = re.compile(r"[a-f0-9]{12,64}\Z")


class LoginPage(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.bodies = []

    def handle_starttag(self, tag, attrs):
        if tag == "body":
            self.bodies.append([value for key, value in attrs if key == "data-return-url"])


def exact_callback(html, expected):
    if not isinstance(html, str) or len(html) > 65536:
        return False
    page = LoginPage()
    try:
        page.feed(html)
        page.close()
    except ValueError:
        return False
    return page.bodies == [[expected]]


def run(args, *, timeout):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "NO_PROXY": "*"})
    except (OSError, subprocess.SubprocessError):
        raise ActivationBlocked("Read-only host observation unavailable") from None
    if result.returncode != 0 or len(result.stdout) > 1048576:
        raise ActivationBlocked("Read-only host observation failed")
    return result.stdout


class HostObservation:
    def __init__(self, runner=run, *, include_tactical=False, include_bridgesquad=False, include_pawn_action=False,
                 registered_policy=None):
        if registered_policy is not None:
            from project_registered_identity_transition import ReleasePolicy
            if not isinstance(registered_policy, ReleasePolicy):
                raise ActivationBlocked("Untrusted registered release policy")
        self.runner = runner
        self.registered_policy = registered_policy
        self.origins = dict(ORIGINS)
        self.include_bridgesquad = include_bridgesquad
        self.include_pawn_action = include_pawn_action
        if include_tactical or include_bridgesquad or include_pawn_action:
            self.origins["tactical"] = "tactical"

    def observe(self):
        ids = self.runner(["docker", "ps", "-aq", "--filter",
                           "label=com.docker.compose.project=" + PROJECT,
                           "--filter", "label=com.docker.compose.service=identity"],
                          timeout=20).splitlines()
        if len(ids) != 1 or not CONTAINER.fullmatch(ids[0]):
            raise ActivationBlocked("Ambiguous Identity container")
        raw = self.runner(["docker", "inspect", ids[0]], timeout=20)
        observer = (self.registered_policy.observe_release if self.registered_policy is not None else
                    observe_pawn if self.include_pawn_action else observe_bridge if self.include_bridgesquad else observe_release)
        return observer(json.loads(raw))

    def _get(self, path):
        raw = self.runner(["curl", "-q", "--silent", "--show-error", "--fail",
                           "--noproxy", "*", "--proto", "=https", "--max-time", "12",
                           "--max-filesize", "65536", "--header", "Cache-Control: no-cache",
                           "--write-out", "\n%{http_code}", HOST + path], timeout=18)
        body, sep, status = raw.rpartition("\n")
        if not sep or status != "200" or len(body) > 65536:
            raise ActivationBlocked("Unexpected public Identity response")
        return body

    def public_sha(self):
        data = json.loads(self._get("/api/identity/release"))
        if (not isinstance(data, dict) or set(data) != {"service", "environment", "source_sha"}
                or data["service"] != "shadowops-identity" or data["environment"] != "staging"
                or not isinstance(data["source_sha"], str) or not SHA.fullmatch(data["source_sha"])):
            raise ActivationBlocked("Public Identity release unverifiable")
        return data["source_sha"]

    def callbacks_ready(self, callbacks):
        if self.registered_policy is not None:
            if not isinstance(callbacks, dict) or not callbacks:
                raise ActivationBlocked("Unknown consumer")
            for app, expected in sorted(callbacks.items()):
                try:
                    pinned = self.registered_policy.consumer.callback_for(app)
                except ValueError:
                    raise ActivationBlocked("Unknown consumer") from None
                if expected != pinned:
                    raise ActivationBlocked("Untrusted callback")
                if not exact_callback(self._get("/login?app=" + app), expected):
                    return False
            return True
        if not isinstance(callbacks, dict) or not callbacks or not set(callbacks) <= set(self.origins):
            raise ActivationBlocked("Unknown consumer")
        for app, expected in sorted(callbacks.items()):
            pinned = "https://staging." + self.origins[app] + ".shadowops.dpdns.org/?shadowops=central"
            if expected != pinned:
                raise ActivationBlocked("Untrusted callback")
            if not exact_callback(self._get("/login?app=" + app), pinned):
                return False
        return True
