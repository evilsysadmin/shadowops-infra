#!/usr/bin/env python3
"""Read-only SSH PQC audit. No target means no network connection.

Use only trusted, existing SSH aliases. A target opens a fresh authenticated
connection and executes true. JSON contains no hostnames, raw logs or keys.
"""
import argparse
import datetime
import json
import os
import re
import subprocess

HYBRID = {
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
}
CLASSICAL = {
    "curve25519-sha256", "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
    "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512", "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1",
    "diffie-hellman-group-exchange-sha1",
}
ALGORITHM = r"[A-Za-z0-9][A-Za-z0-9@._+-]{0,127}"


def run(argv, timeout=15):
    try:
        p = subprocess.run(
            argv, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, errors="replace", timeout=timeout,
            env={**os.environ, "LC_ALL": "C"},
        )
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired):
        return None, "", ""


def inventory():
    rc, out, err = run(["ssh", "-V"])
    match = re.search(r"\bOpenSSH_[A-Za-z0-9._+-]+", out + err)
    version = match.group(0) if rc == 0 and match else None
    rc, out, _ = run(["ssh", "-Q", "kex"])
    supported = sorted(HYBRID.intersection(out.splitlines())) if rc == 0 else None
    rc, out, _ = run(["ssh", "-G", "localhost"])
    policy = re.search(r"^kexalgorithms ([^\r\n]+)$", out, re.M)
    preferred = [v for v in policy.group(1).split(",") if v in HYBRID] if rc == 0 and policy else None
    return {"openssh_version": version, "hybrid_kex_supported": supported,
            "localhost_policy_hybrid_kex": preferred}


def classify(rc, debug):
    result = {"status": "unknown", "kex": None, "host_key_algorithm": None,
              "authenticated_session_ok": rc == 0}
    if rc != 0:
        return result
    for field, label in (("kex", "algorithm"), ("host_key_algorithm", "host key algorithm")):
        matches = re.findall(r"^debug1: kex: " + label + r": (" + ALGORITHM + r")\r?$", debug, re.M)
        if len(matches) == 1:
            result[field] = matches[0]
    if result["kex"] in HYBRID and result["host_key_algorithm"]:
        result["status"] = "hybrid"
    elif result["kex"] in CLASSICAL and result["host_key_algorithm"]:
        result["status"] = "classical"
    return result


def probe(target):
    rc, _, err = run([
        "ssh", "-vv", "-T", "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
        "-o", "ControlMaster=no", "-o", "ControlPath=none",
        "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no", "-o", "PermitLocalCommand=no",
        "-o", "RemoteCommand=none", "-o", "ConnectTimeout=10",
        "--", target, "true",
    ], timeout=30)
    return classify(rc, err)


def self_test():
    sample = ("debug1: kex: algorithm: mlkem768x25519-sha256\n"
              "debug1: kex: host key algorithm: ssh-ed25519\n")
    assert classify(0, sample)["status"] == "hybrid"
    assert classify(0, sample.replace("mlkem768x25519-sha256", "curve25519-sha256"))["status"] == "classical"
    assert classify(255, sample)["status"] == "unknown"
    assert classify(0, sample + sample)["status"] == "unknown"
    assert classify(0, "debug1: kex: algorithm: unknown-alg\n")["status"] == "unknown"
    assert classify(0, "")["status"] == "unknown"
    print("PQC SSH parser self-test passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", help="trusted SSH alias; never included in receipt")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if args.target is not None and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,253}", args.target):
        parser.error("use an existing simple SSH alias")
    receipt = {"schema": 1, "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
               "local": inventory(), "negotiation": probe(args.target) if args.target else None}
    print(json.dumps(receipt, indent=2))
    if args.target and receipt["negotiation"]["status"] != "hybrid":
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
