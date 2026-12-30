"""Read-only Linux sensors and short process activity samples."""
import json
import os
from pathlib import Path
import re
from statistics import median
import subprocess
import time

from .events import new_report, finish_report

CHECKS = ('temperature', 'battery', 'drives', 'applications')


def number(path):
    try:
        return int(path.read_text().strip())
    except (ValueError, OSError):
        return None


def temperature(root):
    readings, gaps = {}, []
    for device in sorted((root / 'class/hwmon').glob('hwmon*')):
        for sensor in sorted(device.glob('temp*_input')):
            key = str(device.resolve().parent) + '/' + (device / 'name').read_text().strip() + '/' + sensor.stem.split('_')[0]
            value = number(sensor)
            if value is None or not -100000 <= value <= 250000:
                gaps.append('Temperature input unavailable')
                continue
            critical = number(sensor.with_name(sensor.name.replace('_input', '_crit')))
            readings[key] = {'celsius': value / 1000,
                             'critical_celsius': critical / 1000 if critical and critical > 0 else None}
    return readings, gaps


def battery(root):
    readings, gaps = {}, []
    for device in sorted((root / 'class/power_supply').glob('*')):
        if (device / 'type').read_text().strip() != 'Battery':
            continue
        for unit in ('energy', 'charge'):
            full = number(device / (unit + '_full'))
            design = number(device / (unit + '_full_design'))
            if full and design and full > 0 and design > 0:
                readings[device.name] = {'capacity_vs_design_pct': round(100 * full / design, 2),
                                         'cycles': number(device / 'cycle_count')}
                break
        else:
            gaps.append('Battery design or full capacity unavailable')
    return readings, gaps


def smart(name):
    try:
        result = subprocess.run(['/usr/sbin/smartctl', '-n', 'standby', '-H', '-j', '/dev/' + name],
                                capture_output=True, timeout=5, check=False)
        if result.returncode < 0 or result.returncode & 7:
            return None
        passed = json.loads(result.stdout)['smart_status']['passed']
        return passed if type(passed) is bool else None
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired):
        return None


def drives(root):
    readings, gaps = {}, []
    for device in sorted((root / 'block').glob('*')):
        if not re.fullmatch(r'(sd[a-z]+|nvme[0-9]+n[0-9]+|hd[a-z]+)', device.name):
            continue
        passed = smart(device.name)
        if passed is None:
            gaps.append('SMART unavailable for ' + device.name)
        else:
            readings[device.name] = {'passed': passed}
    return readings, gaps


def processes(root):
    rows, missing = {}, 0
    for process in root.glob('[0-9]*'):
        try:
            stat = (process / 'stat').read_text(errors='replace')
            name, tail = stat.rsplit(')', 1)
            fields = tail.split()
            key = (process.name, fields[19], name.partition('(')[2])
            if process.stat().st_uid != os.getuid():
                missing += 1
                continue
            try:
                io = {k: int(v) for k, v in (line.split(':') for line in (process / 'io').read_text().splitlines())}
                disk = (io['read_bytes'], io['write_bytes'])
            except (OSError, ValueError, KeyError):
                disk = (None, None)
                missing += 1
            rows[key] = (int(fields[11]) + int(fields[12]), int(fields[21]), *disk)
        except (OSError, ValueError, KeyError, IndexError):
            missing += 1
    return rows, missing


def activity(before, after, seconds):
    apps = {}
    for key in before.keys() & after.keys():
        start, end = before[key], after[key]
        if end[0] < start[0] or end[1] < 0:
            continue
        row = apps.setdefault(key[2], dict(cpu_pct=0, rss_bytes=0, read_bytes=0, write_bytes=0))
        row['cpu_pct'] += 100 * (end[0] - start[0]) / os.sysconf('SC_CLK_TCK') / seconds
        row['rss_bytes'] += end[1] * os.sysconf('SC_PAGE_SIZE')
        for i, field in ((2, 'read_bytes'), (3, 'write_bytes')):
            if row[field] is None or start[i] is None or end[i] is None or end[i] < start[i]:
                row[field] = None
            else:
                row[field] += end[i] - start[i]
    for row in apps.values():
        row['cpu_pct'] = round(row['cpu_pct'], 2)
    return apps


def applications(root):
    start = time.monotonic()
    before, lost = processes(root)
    time.sleep(1)
    after, missing = processes(root)
    elapsed = time.monotonic() - start
    gaps = []
    if lost or missing or before.keys() != after.keys():
        gaps.append('Some processes exited, started or lacked readable counters')
    return activity(before, after, elapsed), gaps


def trends(store, readings):
    samples = {}
    with store.connect() as db:
        for (raw,) in db.execute("""SELECT body FROM reports WHERE json_extract(body,'$.event_type')='health'
                                    ORDER BY started_at DESC LIMIT 24"""):
            previous = json.loads(raw)['readings']
            for group, metric in [('temperature', 'celsius'), ('battery', 'capacity_vs_design_pct')]:
                for key in readings[group].keys() & previous[group].keys():
                    samples.setdefault((group, key, metric), []).append(previous[group][key][metric])
    for (group, key, metric), values in samples.items():
        if len(values) >= 3:
            row = readings[group][key]
            row['prior_median'] = median(values)
            row['delta'] = round(row[metric] - row['prior_median'], 2)
            row['prior_samples'] = len(values)


def collect(store, root=Path('/sys'), proc=Path('/proc')):
    report = new_report('health', CHECKS, 'checks')
    report['limitations'] = ['Current user processes grouped by kernel name. Shared pages may be counted repeatedly.',
                             'CPU percent uses one core as 100%. Disk bytes cover the brief sample only.',
                             'Only visible hwmon sensors, battery capacity and supported SMART devices are included.']
    report['coverage']['discovered'] = len(CHECKS)
    readings = report['readings'] = {}
    for name, probe in zip(CHECKS, (temperature, battery, drives, applications)):
        if any(store.setting(k, False) for k in ('emergency_stop', 'maintenance_mode')):
            raise InterruptedError('Health sampling paused')
        try:
            rows, gaps = probe(proc if name == 'applications' else root)
        except (OSError, ValueError):
            rows, gaps = {}, ['Sensor or counter access unavailable']
        readings[name] = rows
        if rows:
            report['coverage']['checked'] += 1
        elif not gaps:
            gaps.append('No supported readings available')
        report['skipped'].extend(dict(path=name, reason=g) for g in gaps)
    if not report['coverage']['checked']:
        report['errors'].append('No health readings were available')
    for key, row in readings['temperature'].items():
        if row['critical_celsius'] is not None and row['celsius'] >= row['critical_celsius']:
            report['findings'].append(dict(path=key, summary='Sensor reached its reported critical temperature'))
    for key, row in readings['drives'].items():
        if not row['passed']:
            report['findings'].append(dict(path=key, summary='Drive reported failed SMART health'))
    if report['findings']:
        report['severity'] = 'urgent'
    trends(store, readings)
    finish_report(report)
    store.save(report)
    store.prune()
    return report
