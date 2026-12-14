"""Resolve a regional cut against the controller's deployed route inventory."""
from ipaddress import IPv4Address
from itertools import permutations


def targets(plan, region, loss):
    if region not in ('asia', 'europe', 'us') or loss not in (50, 100):
        raise ValueError('Unknown regional loss condition')
    hosts = plan['endpoints']
    regions = plan['regions']
    if set(hosts) != set(regions) or len(set(hosts.values())) != 16:
        raise ValueError('Invalid committee inventory')
    for addr in hosts.values():
        IPv4Address(addr)
    group = {node for node in hosts if regions[node] == region}
    size = 6 if region == 'us' else 5
    if (len(group) != size or len(hosts) != 16 or plan['threshold'] != 11
            or (plan['proposer'] in group) != (region == 'us')):
        raise ValueError('Unexpected committee split, proposer location or threshold')
    expected = {(a, b) for a, b in permutations(hosts, 2) if (a in group) != (b in group)}
    profile = plan['profiles'][region]
    links = [tuple(link) for link in profile['links']]
    if loss not in profile['loss_pct'] or len(links) != len(expected) or set(links) != expected:
        raise ValueError('Regional profile differs from the deployed committee cut')
    return {node: [hosts[b] for b in hosts if (node, b) in expected] for node in hosts}
