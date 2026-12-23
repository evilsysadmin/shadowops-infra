#!/usr/bin/env python3
"""Render advisory fleet release reports consistently; never contact providers."""
import argparse
import json
import os
from pathlib import Path


def cell(value):
    return str(value).replace("|", "&#124;").replace("\r", " ").replace("\n", " ")


def render(report):
    if (not isinstance(report, dict) or report.get("publish_authorized") is not False
            or report.get("deployment") != "not-verified"):
        raise ValueError("Unexpected advisory fleet report")
    rows = report["projects"]
    actions = {p["project"]: p["action"] for p in report["plan"]["projects"]}
    names = [row["project"] for row in rows]
    if len(names) != len(set(names)) or set(names) != set(actions):
        raise ValueError("Fleet report project/plan mismatch")
    lines = ["## Fleet release observation (advisory only)", "",
             "| Project | Source | Staging | Protection | Proposed action | Diagnostic |",
             "|---|---|---|---|---|---|"]
    for row in rows:
        stage = row.get("staging", {})
        values = (row["project"], row["status"], stage.get("status", "not-observed"),
                  stage.get("protection", {}).get("status", "not-observed"),
                  actions[row["project"]], "; ".join(
                      reason for reason in (row.get("reason"), stage.get("reason"),
                          stage.get("protection", {}).get("reason")) if reason) or "-")
        lines.append("| " + " | ".join(cell(value) for value in values) + " |")
    metrics = [(row["project"], row.get("github_transport")) for row in rows
               if row.get("github_transport") is not None]
    if metrics:
        lines += ["", "### GitHub transport (this observation only)", "",
                  "| Project | Attempts | Retries | Recovered reads | Unavailable reads |",
                  "|---|---:|---:|---:|---:|"]
        keys = ("attempts", "retries", "recovered", "unavailable")
        for project, counts in metrics:
            if (not isinstance(counts, dict) or set(counts) != set(keys)
                    or any(type(counts[key]) is not int or counts[key] < 0 for key in keys)):
                raise ValueError("Invalid GitHub transport counters")
            lines.append("| " + " | ".join([cell(project)] + [str(counts[key]) for key in keys]) + " |")
    lines += ["", "No publication authorized. Authenticated access and deployed bytes are not verified.", ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
        try:
            content = render(json.loads(args.report.read_text(encoding="utf-8")))
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            out.write("## Fleet release observation (advisory only)\n\nNo valid report produced. See the observation step.\n")
            return 1
        out.write(content)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
