"""Local, fail-closed acceptance helpers. Never import or execute a submitted runner."""
import datetime as dt
import hashlib
import json
import math
import re
from pathlib import Path


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def strict_json(raw):
    def pairs(items):
        result = dict(items)
        require(len(items) == len(result), 'duplicate property')
        return result
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: require(False, 'invalid number'))


def check_result(raw, group, version, commit, expected, start, end):
    result = strict_json(raw)
    require(result['id'] == group and result['candidateVersion'] == version and result['commitSha'] == commit,
            'identity mismatch')
    require(start <= dt.datetime.fromisoformat(result['capturedUtc']) <= end, 'stale evidence')
    checks = result['assertions']
    require(isinstance(checks,list) and checks and result['passed'] is True, 'failed or empty')
    names = [x['name'] for x in checks]
    require(all(type(x) is str and x.strip() for x in names) and len(names)==len(set(names))
            and set(names)==set(expected) and len(expected)==len(checks), 'assertion set')
    require(all(x['passed'] is True for x in checks), 'failed assertion')
    for key, value in [('passedCount',len(names)), ('assertionCount',len(names)), ('failedCount',0)]:
        require(type(result[key]) is int and result[key]==value, 'bad counters')
    return result


def check_network(core, system):
    # Input is the allowlisted, anonymized B01 report, not the actual adapter objects.
    require(set(core)=={'recommendedPhysicalIfIndex','recommendedQualified','physicalAdapters',
        'virtualOrTunnelAdapters','systemProxyEnabled','systemProxyConfigured','hostTunnelDetected',
        'fakeIpDetected'}, 'unexpected fields')
    require(set(system) <= {'capturedAt','upAdapters','ipv4DefaultRoutes','lowestMetricIfIndexes','hasMetricTie',
        'multiEgressCount','systemProxyEnabled','systemProxyConfigured'},'unexpected system fields')
    for row in system['upAdapters']:
        require(set(row) <= {'ifIndex','Virtual','InterfaceType','Status'} and type(row['ifIndex']) is int and
                row['ifIndex'] > 0 and type(row['Virtual']) is bool, 'system adapter')
    for route in system['ipv4DefaultRoutes']:
        require(set(route) <= {'ifIndex','routeMetric','interfaceMetric','effectiveMetric'} and
                type(route['ifIndex']) is int and route['ifIndex'] > 0, 'default route')
    for key in ('systemProxyEnabled','systemProxyConfigured'):
        require(type(core[key]) is bool and core[key] is system[key], 'proxy mismatch')
    adapters = system['upAdapters']
    by_id = {x['ifIndex']:x for x in adapters}
    require(len(by_id)==len(adapters), 'ambiguous system index')
    routes = {x['ifIndex'] for x in system['ipv4DefaultRoutes']}
    require(routes <= set(by_id), 'unknown route')
    seen, eligible = set(), set()
    for virtual, rows in [(False,core['physicalAdapters']),(True,core['virtualOrTunnelAdapters'])]:
        for row in rows:
            require(set(row) <= {'ifIndex','category','interfaceType','isUp','isTunnelOrVirtual','ipv4Count',
                                 'gatewayCount','dnsCount'}, 'unexpected adapter fields')
            idx = row['ifIndex']
            require(type(idx) is int and idx>0 and idx not in seen and idx in by_id, 'unknown or duplicate index')
            seen.add(idx)
            require(by_id[idx]['Virtual'] is virtual and row['isTunnelOrVirtual'] is virtual and
                    by_id[idx]['Status']=='Up' and row['isUp'] is True, 'adapter classification')
            if not virtual and row['ipv4Count']>0 and row['gatewayCount']>0 and idx in routes:
                eligible.add(idx)
    require(not (routes & {i for i,x in by_id.items() if x['Virtual'] is False}) - eligible,
            'physical route missing')
    selected = core['recommendedPhysicalIfIndex']
    require((type(selected) is int and selected in eligible and core['recommendedQualified'] is True)
            or (selected is None and not eligible and core['recommendedQualified'] is False), 'invalid recommendation')


def validate_ui(folder, version, commit):
    info = strict_json((folder/'ui.json').read_bytes())
    require(info['version']==version and info['commit']==commit and info['mode']=='offscreen','UI identity')
    names = {f'page{i}-{theme}-{mode}' for theme in ('day','dark') for i in range(5)
             for mode in ('normal','narrow','sim150','end','blocked') if mode=='normal'
             or (mode in ('narrow','sim150') and i in (0,1,3,4)) or (mode=='end' and i in (3,4))
             or (mode=='blocked' and i==0)} | {'page0-day-return'}
    names |= {f'page4-{theme}-{mode}' for theme in ('day','dark') for mode in ('privacy','privacy-narrow','profiles')}
    browser = {f'page2-{theme}-browser' for theme in ('day','dark')}
    if browser.intersection(info['frames']):
        names |= browser
    require(len(info['frames'])==len(names) and set(info['frames'])==names=={p.stem for p in folder.glob('*.png')}, 'frames')
    for name in names:
        with (folder/(name+'.png')).open('rb') as f:
            require(f.read(8)==b'\x89PNG\r\n\x1a\n','invalid image')
    def luminance(color):
        require(re.fullmatch('#FF[0-9a-fA-F]{6}',color),'nonopaque color')
        values=[int(color[i:i+2],16)/255 for i in (3,5,7)]
        return sum(w*(v/12.92 if v<=.04045 else ((v+.055)/1.055)**2.4)
                   for w,v in zip((.2126,.7152,.0722),values))
    require(len(info['checks'])==(90 if browser <= names else 84),'check count')
    for check in info['checks']:
        dark,light=sorted(luminance(check[k]) for k in ('foreground','background'))
        ratio=(light+.05)/(dark+.05)
        require(check['frame'] in names and ratio>=4.5 and math.isclose(ratio,check['ratio'],abs_tol=1e-9),'contrast')
    return info


def run_steps(guard, plan, execute):
    """execute must dispatch, complete and validate each result before returning True."""
    try:
        for name, args in plan:
            guard.await_ready()
            require(execute(name,args) is True and guard.check() and not guard.inflight, 'step rejected')
    except BaseException:
        guard.stop('step_failure')
        raise
