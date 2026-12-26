#!/usr/bin/env python3
"""Evidence only: fixed, isolated A1 candidate. No host command or allocation."""
from __future__ import annotations

import json
import math
import os
import re
import sys

import cka_lab_free_capacity as free
from oci_control_plane import InventoryError, SHAPE, config_from_env

REGION = 'eu-frankfurt-1'
OCPUS, MEMORY_GB, BOOT_GB = 1, 6, 50


def number(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise InventoryError('Invalid quota or shape observation')
    return value


def domain_label(name):
    if not isinstance(name, str):
        raise InventoryError('Unknown availability domain')
    match = re.fullmatch(r'[A-Za-z0-9]+:EU-FRANKFURT-1-AD-([1-3])', name)
    if match is None:
        raise InventoryError('Unknown availability domain')
    return 'AD-' + match.group(1)


def capacity_evidence(data, domain, tenancy):
    if (getattr(data, 'availability_domain', None) != domain or
            getattr(data, 'compartment_id', None) != tenancy):
        raise InventoryError('Capacity response identity mismatch')
    rows = getattr(data, 'shape_availabilities', None)
    if not isinstance(rows, list) or not 1 <= len(rows) <= 3:
        raise InventoryError('Capacity response ambiguous')
    seen = set()
    statuses = set()
    for row in rows:
        fault = getattr(row, 'fault_domain', None)
        if fault is not None and (not isinstance(fault, str) or not re.fullmatch(r'FAULT-DOMAIN-[1-3]', fault)):
            raise InventoryError('Unknown fault domain')
        if fault in seen or (len(rows)>1 and fault is None):
            raise InventoryError('Capacity response duplicate or mixed scope')
        seen.add(fault)
        shape = getattr(row, 'instance_shape_config', None)
        if (getattr(row, 'instance_shape', None) != SHAPE or
                number(getattr(shape, 'ocpus', None)) != OCPUS or
                number(getattr(shape, 'memory_in_gbs', None)) != MEMORY_GB or
                getattr(shape, 'baseline_ocpu_utilization', None) not in (None, 'BASELINE_1_1')):
            raise InventoryError('Capacity response shape mismatch')
        status = getattr(row, 'availability_status', None)
        count = getattr(row, 'available_count', None)
        if status == 'AVAILABLE' and type(count) is int and count > 0:
            statuses.add(status)
        elif status in ('OUT_OF_HOST_CAPACITY', 'HARDWARE_NOT_SUPPORTED') and (count is None or type(count) is int and count == 0):
            statuses.add(status)
        else:
            raise InventoryError('Capacity response unverified')
    # One reported fault domain is enough for a positive observation, not
    # an allocation guarantee. Do not claim unavailable on partial FD data.
    scope = 'whole-ad' if seen == {None} else ('all-fault-domains' if len(seen) == 3 else 'partial-fault-domains')
    if 'AVAILABLE' in statuses:
        state = 'available'
    elif scope != 'partial-fault-domains':
        state = 'unavailable'
    else:
        state = 'unknown'
    # Preserve the finite provider reason rather than conflate unsupported
    # hardware and exhausted host capacity. Do not emit provider identifiers,
    # raw responses, exception text or available host counts.
    return {'physical_capacity': state, 'provider_statuses': sorted(statuses),
            'reported_scope': scope}


def inspect(sdk, config):
    if config.get('region') != REGION:
        raise InventoryError('Only the reviewed home region is permitted')
    current = free.inspect(sdk, config)
    # The existing CKA preflight models the same size, but can deliberately
    # avoid charging a second allocation if its own runner already exists.
    # A production VM is additional: never consume that conditional headroom.
    expected = {'shape': SHAPE, 'ocpus': OCPUS, 'memory_in_gbs': MEMORY_GB, 'boot_volume_gbs': BOOT_GB}
    if current['proposed_runner'] != expected or current['runner_present']:
        raise InventoryError('Conflicting candidate or inventory contract')
    report = {'schema': 1, 'region': REGION, 'candidate': expected,
              'free_envelope_fits': current['fits_free_capacity'], 'used': current['used'],
              'domains': [], 'placement_guaranteed': False, 'allocation_performed': False,
              'production_admission': False, 'cost_verified': False}
    if not current['fits_free_capacity']:
        return report
    tenancy = config['tenancy']
    domains = free.rows(sdk, sdk.identity.IdentityClient(config).list_availability_domains, tenancy)
    labels = [(domain_label(getattr(d, 'name', None)), d.name) for d in domains]
    if len(labels) != 3 or {label for label, _ in labels} != {'AD-1','AD-2','AD-3'}:
        raise InventoryError('Incomplete Frankfurt availability domains')
    limits = sdk.limits.LimitsClient(config, timeout=(10, 30))
    compute = sdk.core.ComputeClient(config, timeout=(10, 30))
    never = sdk.retry.NoneRetryStrategy()
    m = sdk.core.models
    for label, name in sorted(labels):
        observation = {'ad': label, 'root_quota': 'unknown', 'physical_capacity': 'not-requested',
                       'root_available': None, 'provider_statuses': [], 'reported_scope': None}
        try:
            cpu = number(limits.get_resource_availability('compute', 'standard-a1-core-count', tenancy,
                availability_domain=name, retry_strategy=never).data.available)
            mem = number(limits.get_resource_availability('compute', 'standard-a1-memory-count', tenancy,
                availability_domain=name, retry_strategy=never).data.available)
            observation['root_available'] = {'ocpus': cpu, 'memory_in_gbs': mem}
            observation['root_quota'] = 'fits' if cpu >= OCPUS and mem >= MEMORY_GB else 'insufficient'
        except Exception:
            pass  # provider exception details are never returned or printed
        if observation['root_quota'] == 'fits':
            # Creates a report, not a reservation or VM; no launch/resize API.
            # Single bounded request per AD; no retry or grant escalation.
            observation['physical_capacity'] = 'unknown'
            try:
                request = m.CreateComputeCapacityReportDetails(compartment_id=tenancy,
                    availability_domain=name, shape_availabilities=[m.CreateCapacityReportShapeAvailabilityDetails(
                        instance_shape=SHAPE, instance_shape_config=m.CapacityReportInstanceShapeConfig(
                            ocpus=OCPUS, memory_in_gbs=MEMORY_GB))])
                result = compute.create_compute_capacity_report(request, retry_strategy=never).data
                observation.update(capacity_evidence(result, name, tenancy))
            except Exception:
                pass
        report['domains'].append(observation)
    return report


def main():
    try:
        import oci
        report = inspect(oci, config_from_env(oci, os.environ))
    except Exception:
        print('SHADOWOPS_PRODUCTION_HOST_CANDIDATE_BLOCKED inventory-unverified', file=sys.stderr)
        return 1
    print('SHADOWOPS_PRODUCTION_HOST_CANDIDATE ' + json.dumps(report, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
