#!/usr/bin/env python3
"""Read only existing A1 history from OCI Monitoring; never an admission."""
from __future__ import annotations

import datetime as dt
import json
import math
import os
import re
import statistics
import sys
from typing import Any

from oci_control_plane import config_from_env, resolve_existing_host

NAMESPACE = "oci_computeagent"
STEP = dt.timedelta(minutes=5)
WINDOWS = {"24h": 288, "7d": 2016}
# No dimensions, metric names, periods, or queries supplied by a caller.
METRICS = {
    "cpu_mean_pct": ("CpuUtilization", "mean", 100),
    "cpu_peak_pct": ("CpuUtilization", "max", 100),
    "load_peak_processes": ("LoadAverage", "max", None),
    "disk_read_ops_per_second": ("DiskIopsRead", "last", None),
    "disk_write_ops_per_second": ("DiskIopsWritten", "last", None),
}
INSTANCE_ID = re.compile(r"ocid1\.instance\.[A-Za-z0-9._-]{1,250}")


class InvalidSeries(ValueError):
    pass


def end_time(now: dt.datetime) -> dt.datetime:
    now = now.astimezone(dt.timezone.utc)
    # Leave at least two intervals for late reporting.
    return now.replace(minute=now.minute // 5 * 5, second=0, microsecond=0) - 2 * STEP


def parse_points(rows: Any, metric: str, resource: str, compartment: str,
                 start: dt.datetime, end: dt.datetime, maximum: int | None):
    if not isinstance(rows, list) or len(rows) > 1:
        raise InvalidSeries("ambiguous response")
    if not rows:
        return {}
    row = rows[0]
    if (row.name != metric or row.namespace != NAMESPACE or row.compartment_id != compartment
            or not isinstance(row.dimensions, dict) or row.dimensions.get("resourceId") != resource):
        raise InvalidSeries("identity mismatch")
    values = row.aggregated_datapoints
    if not isinstance(values, list) or len(values) > WINDOWS["7d"] + 2:
        raise InvalidSeries("response size")
    result = {}
    seen = set()
    for point in values:
        stamp, value = point.timestamp, point.value
        if not isinstance(stamp, dt.datetime) or stamp.utcoffset() is None:
            raise InvalidSeries("timestamp")
        stamp = stamp.astimezone(dt.timezone.utc)
        if stamp < start or stamp > end or stamp.minute % 5 or stamp.second or stamp.microsecond or stamp in seen:
            raise InvalidSeries("timestamp range/duplicate")
        seen.add(stamp)
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            raise InvalidSeries("metric value")
        if maximum is not None and value > maximum:
            raise InvalidSeries("percent value")
        # A provider may include the end boundary; don't count it as another interval.
        if stamp < end:
            result[stamp] = float(value)
    return result


def summarize(points: dict, end: dt.datetime, intervals: int, counter: bool,
              state: str, cpu_mean: bool = False):
    samples = []
    decreases = 0
    start = end - intervals * STEP
    for i in range(intervals):
        stamp = start + i * STEP
        if stamp not in points:
            continue
        value = points[stamp]
        if counter:
            if stamp - STEP not in points:
                continue
            delta = value - points[stamp - STEP]
            # Do not bridge gaps or treat a counter reset as idle IO. Resets
            # within a bucket that have already recovered cannot be detected.
            if delta < 0:
                decreases += 1
                continue
            value = delta / STEP.total_seconds()
        samples.append(value)
    count = len(samples)
    report = {
        "status": state if state != "observed" else ("complete" if count == intervals else "partial" if count else "missing"),
        "samples": count, "expected": intervals,
        "coverage_pct": round(100 * count / intervals, 2),
        "mean": None, "p95": None, "peak": None,
    }
    if counter:
        report["counter_decreases_excluded"] = decreases
    if cpu_mean:
        report["intervals_ge_80_pct"] = sum(v >= 80 for v in samples) if count else None
        report["intervals_ge_95_pct"] = sum(v >= 95 for v in samples) if count else None
    if count:
        ordered = sorted(samples)
        report.update(mean=round(statistics.fmean(samples), 3),
                      p95=round(ordered[math.ceil(0.95 * count) - 1], 3),
                      peak=round(ordered[-1], 3))
    return report


def observe(sdk: Any, config: dict, now: dt.datetime):
    if config["region"] != "eu-frankfurt-1":
        raise InvalidSeries("unexpected region")
    compartment, resource = resolve_existing_host(sdk, config)
    if not INSTANCE_ID.fullmatch(resource):
        raise InvalidSeries("invalid pinned instance ID")
    end = end_time(now)
    start = end - (WINDOWS["7d"] + 1) * STEP
    model = sdk.monitoring.models.SummarizeMetricsDataDetails
    client = sdk.monitoring.MonitoringClient(config, timeout=(5, 25))
    result = {"schema": 1, "region": "eu-frankfurt-1", "namespace": NAMESPACE,
              "interval_seconds": int(STEP.total_seconds()),
              "observation_end_utc": end.isoformat(), "host_mutations": "none",
              "production_admission": False, "windows": {window: {} for window in WINDOWS}}
    for label, (metric, statistic, maximum) in METRICS.items():
        data = model(namespace=NAMESPACE, query=f'{metric}[5m]{{resourceId = "{resource}"}}.{statistic}()',
                     start_time=start, end_time=end, resolution="5m")
        points = {}
        # The OCI Monitoring request uses POST but the action only queries data.
        # No Run Command, alarms, metric emission, state modifications or retries.
        try:
            rows = client.summarize_metrics_data(compartment, data,
                retry_strategy=sdk.retry.NoneRetryStrategy()).data
        except Exception as exc:
            status = getattr(exc, "status", None)
            state = ("not-authorized-or-not-found" if type(status) is int and status in (401, 403, 404)
                     else "unavailable")
        else:
            try:
                points = parse_points(rows, metric, resource, compartment, start, end, maximum)
                state = "observed"
            except (InvalidSeries, AttributeError, TypeError, OverflowError):
                state = "invalid"
        for window, intervals in WINDOWS.items():
            result["windows"][window][label] = summarize(
                points, end, intervals, statistic == "last", state, label == "cpu_mean_pct")
    return result


def main():
    if len(sys.argv) != 1:
        return 2
    try:
        import oci
        report = observe(oci, config_from_env(oci, os.environ), dt.datetime.now(dt.timezone.utc))
    except Exception:
        # Never reproduce provider messages, IDs, query strings or credentials.
        print("SHADOWOPS_A1_LOAD_BLOCKED: pinned host, config or Monitoring unavailable", file=sys.stderr)
        return 1
    print("SHADOWOPS_A1_LOAD_OBSERVED " + json.dumps(report, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
