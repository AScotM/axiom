#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Axiom: read-only Linux system consistency auditor."""
import argparse
import dataclasses
import datetime
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from collections import Counter

VERSION = '1.0.0'

@dataclasses.dataclass
class Finding:
    key: str
    state: str
    message: str
    evidence: object = None
    advice: str = ''


def command(*args):
    if not shutil.which(args[0]):
        return None
    try:
        result = subprocess.run(args, capture_output=True, text=True, errors='replace', timeout=15, env={**os.environ, 'LC_ALL':'C'})
        return result.returncode, result.stdout.strip(), result.stderr.strip()
    except (OSError, subprocess.TimeoutExpired):
        return None


def read(path):
    try:
        return pathlib.Path(path).read_text(errors='replace')
    except OSError:
        return None


def finding(key, state, message, evidence=None, advice=''):
    return Finding(key, state, message, evidence, advice)


def kernel():
    running = os.uname().release
    result = command('rpm', '-q', '--qf', '%{VERSION}-%{RELEASE}.%{ARCH}\\n', 'kernel-core')
    if result and result[0] == 0:
        versions = result[1].splitlines()
    else:
        result = command('dpkg-query', '-W', '-f=${db:Status-Abbrev} ${Package}\\n', 'linux-image-*')
        if result and result[0] == 0:
            versions = [line.split()[1][12:] for line in result[1].splitlines() if line.startswith('ii ') and re.match(r'linux-image-\d', line.split()[1])]
        else:
            return [finding('kernel.inventory','unknown','Installed kernel inventory unavailable',running)]
    return [finding('kernel.inventory','pass' if running in versions else 'warn','Running kernel is installed' if running in versions else 'Running kernel not found in supported package inventory',{'running':running,'installed':versions},'Check boot selection and package inventory; other kernel packages may be in use.')]


def systemd():
    result = command('systemctl','--failed','--no-legend','--plain','--no-pager')
    if not result or result[0] != 0:
        return [finding('systemd.failed','unknown','Systemd manager unavailable')]
    units = [line.split()[0] for line in result[1].splitlines() if line.split()]
    return [finding('systemd.failed','warn' if units else 'pass','Failed units present' if units else 'No failed units',units,'Inspect systemctl status and journalctl -u for affected units.')]


def processes():
    deleted = []
    denied = 0
    scanned = 0
    for proc in pathlib.Path('/proc').iterdir():
        if not proc.name.isdigit():
            continue
        try:
            with (proc/'maps').open(errors='replace') as stream:
                paths = sorted({line.split(None,5)[-1].strip() for line in stream if line.rstrip().endswith(' (deleted)') and '/' in line})
            scanned += 1
            if paths:
                deleted.append({'pid':int(proc.name),'paths':paths[:20]})
        except PermissionError:
            denied += 1
        except OSError:
            continue
    state = 'warn' if deleted else 'unknown' if denied or not scanned else 'pass'
    return [finding('processes.deleted',state,'Deleted mapped files observed' if deleted else 'No deleted mappings observed in readable processes',{'scanned':scanned,'denied':denied,'affected':deleted},'Review affected processes; deleted mappings are not necessarily stale libraries.')]


def unescape_mount(value):
    return re.sub(r'\\([0-7]{3})',lambda m:chr(int(m.group(1),8)),value)


def storage():
    fstab, mounts = read('/etc/fstab'), read('/proc/self/mountinfo')
    if fstab is None or mounts is None:
        return [finding('storage.mounts','unknown','Mount inventory unavailable')]
    active = {unescape_mount(line.split()[4]) for line in mounts.splitlines() if len(line.split()) > 5}
    missing = []
    for line in fstab.splitlines():
        fields = line.split('#',1)[0].split()
        if len(fields)<4:
            continue
        source,target,kind,options = fields[:4]
        if kind in {'swap','autofs'} or set(options.split(',')) & {'noauto','nofail','x-systemd.automount','_netdev'}:
            continue
        if target.startswith('/') and unescape_mount(target) not in active:
            missing.append(unescape_mount(target))
    return [finding('storage.mounts','warn' if missing else 'pass','Configured mount targets absent' if missing else 'Required fstab targets observed',missing,'Inspect findmnt and mount units; namespace differences may explain missing mounts.')]


def security():
    live = read('/sys/fs/selinux/enforce')
    config = read('/etc/selinux/config')
    match = re.search(r'^\s*SELINUX\s*=\s*(\w+)',config or '',re.M)
    expected = match.group(1) if match else None
    actual = {'1':'enforcing','0':'permissive'}.get((live or '').strip())
    if actual is None:
        return [finding('security.selinux','unknown','SELinux runtime state not visible',{'configured':expected})]
    return [finding('security.selinux','warn' if expected and actual != expected else 'pass','SELinux runtime/configuration comparison',{'runtime':actual,'configured':expected},'Review policy and boot arguments before changing enforcement.')]


def networking():
    sockets = command('ss','-H','-lntu')
    firewall = command('firewall-cmd','--state')
    if not sockets or sockets[0] != 0:
        return [finding('networking.visibility','unknown','Listening socket inventory unavailable')]
    return [finding('networking.visibility','unknown','Socket inventory collected; effective firewall reachability not established',{'listeners':sockets[1].splitlines(),'firewalld':firewall[1] if firewall else None},'Review active zones, nftables rules, interfaces and upstream filtering.')]


def packages():
    if shutil.which('rpm'):
        result = command('rpm','-qa','--qf','%{NAME}\\n')
        return [finding('packages.inventory','pass' if result and result[0]==0 else 'unknown','RPM inventory query',{'count':len(result[1].splitlines()) if result and result[0]==0 else None},'Inventory readability does not establish package file integrity.')]
    result = command('dpkg','--audit')
    return [finding('packages.inventory','unknown' if not result or result[0] else 'warn' if result[1] else 'pass','Debian package audit',result[1] if result else None)]


def resources():
    base = pathlib.Path('/sys/fs/cgroup')
    if not (base/'cgroup.controllers').exists():
        return [finding('resources.memory','unknown','Cgroup v2 not visible')]
    membership = read('/proc/self/cgroup') or ''
    match = re.search(r'^0::(/.*)$',membership,re.M)
    group = base / match.group(1).lstrip('/') if match else base
    current, limit = read(group/'memory.current'), read(group/'memory.max')
    try:
        usage = int(current.strip())
        maximum = None if limit.strip()=='max' else int(limit.strip())
    except (AttributeError,ValueError):
        return [finding('resources.memory','unknown','Cgroup memory counters unavailable')]
    high = maximum is not None and maximum > 0 and usage/maximum >= .9
    return [finding('resources.memory','warn' if high else 'pass','Current cgroup memory usage versus local limit',{'current':usage,'limit':maximum},'Ancestor limits may be more restrictive.')]


def persistence():
    result = command('systemctl','list-unit-files','--type=service','--state=enabled','--no-legend','--no-pager')
    if not result or result[0]:
        return [finding('persistence.services','unknown','Enabled service inventory unavailable')]
    return [finding('persistence.services','unknown','Enabled services inventoried; inactive enabled units are not inherently inconsistent',result[1].splitlines())]


def configuration():
    paths = ['/etc/fstab','/etc/selinux/config','/etc/ssh/sshd_config','/etc/sysctl.conf']
    hashes = {}
    for path in paths:
        try:
            hashes[path] = hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
        except OSError:
            hashes[path] = None
    return [finding('configuration.hashes','unknown','Configuration fingerprints collected; baseline required to assess drift',hashes)]


COLLECTORS = {fn.__name__:fn for fn in (kernel,systemd,processes,storage,security,networking,packages,resources,persistence,configuration)}


def collect(names):
    findings = []
    for name in names:
        try:
            findings.extend(COLLECTORS[name]())
        except (OSError,ValueError) as exc:
            findings.append(finding(name+'.error','unknown',str(exc)))
    counts = Counter(item.state for item in findings)
    evaluated = counts['pass']+counts['warn']+counts['fail']
    score = round(100*(counts['pass']+.5*counts['warn'])/evaluated,1) if evaluated else None
    return {'version':VERSION,'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat(),'host':os.uname().nodename,'boot_id':(read('/proc/sys/kernel/random/boot_id') or '').strip(),'score':score,'coverage':evaluated/len(findings) if findings else 0,'counts':dict(counts),'findings':[dataclasses.asdict(item) for item in findings]}


def digest(report):
    return hashlib.sha256(json.dumps(report,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()


def save(path,report):
    target=pathlib.Path(path)
    with tempfile.NamedTemporaryFile(mode='w',dir=target.parent,delete=False) as stream:
        temporary=stream.name
        try:
            json.dump({'schema':1,'digest':digest(report),'report':report},stream,indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            os.unlink(temporary)
            raise
    try:
        os.replace(temporary,target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def load(path):
    envelope=json.loads(pathlib.Path(path).read_text())
    if envelope.get('schema')!=1 or digest(envelope['report'])!=envelope.get('digest'):
        raise ValueError('Invalid snapshot schema or fingerprint')
    return envelope['report']


def compare(old,new):
    if old['host']!=new['host']:
        raise ValueError('Snapshot host differs')
    before={x['key']:x for x in old['findings']}
    changes=[]
    for item in new['findings']:
        previous=before.get(item['key'])
        if not previous:
            continue
        if item['key']=='configuration.hashes':
            for path,value in item['evidence'].items():
                prior=previous['evidence'].get(path)
                if prior is not None and value is not None and prior!=value:
                    changes.append({'key':path,'change':'content fingerprint changed'})
        elif previous['state']!=item['state']:
            changes.append({'key':item['key'],'old':previous['state'],'new':item['state']})
    return changes


def render(report,explain=False):
    print('\nA X I O M  |  Linux System Consistency Auditor')
    print('='*65)
    print(f"Score: {report['score']} / 100  |  Coverage: {report['coverage']:.0%}")
    for item in report['findings']:
        print(f"[{item['state'].upper():7}] {item['key']:25} {item['message']}")
        if explain:
            print('  Evidence:',json.dumps(item['evidence'],ensure_ascii=True))
            if item['advice']:
                print('  Advice:',item['advice'])
    for change in report.get('changes',[]):
        print('DRIFT:',json.dumps(change))


class Tests(unittest.TestCase):
    def test_mount_escape(self):
        self.assertEqual(unescape_mount(r'/a\040b'),'/a b')
    def test_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            path=pathlib.Path(directory)/'snapshot.json'
            report={'host':'test','findings':[]}
            save(path,report)
            self.assertEqual(load(path),report)
            data=json.loads(path.read_text());data['report']['host']='changed';path.write_text(json.dumps(data))
            with self.assertRaises(ValueError):load(path)
    def test_missing_hash(self):
        old={'host':'test','findings':[{'key':'configuration.hashes','evidence':{'a':'x'}}]}
        new={'host':'test','findings':[{'key':'configuration.hashes','evidence':{'a':None}}]}
        self.assertEqual(compare(old,new),[])


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version',action='version',version=VERSION)
    parser.add_argument('--only',nargs='+',choices=COLLECTORS)
    parser.add_argument('--dashboard',action='store_true')
    parser.add_argument('--audit',action='store_true')
    parser.add_argument('--explain',action='store_true')
    parser.add_argument('--snapshot')
    parser.add_argument('--compare')
    parser.add_argument('--watch',action='store_true')
    parser.add_argument('--interval',type=float,default=10)
    parser.add_argument('--count',type=int,default=0)
    parser.add_argument('--format',choices=['text','json'],default='text')
    parser.add_argument('--self-test',action='store_true')
    args=parser.parse_args()
    if args.self_test:
        return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if not 0<args.interval<=86400 or args.count<0:
        parser.error('Invalid interval or count')
    try:
        baseline=load(args.compare) if args.compare else None
        cycle=0
        while True:
            report=collect(args.only or COLLECTORS)
            if baseline is not None:report['changes']=compare(baseline,report)
            if args.snapshot:save(args.snapshot,report)
            if args.format=='json':print(json.dumps(report,indent=None if args.watch else 2))
            else:render(report,args.explain)
            cycle+=1
            if not args.watch or (args.count and cycle>=args.count):break
            time.sleep(args.interval)
        return 1 if args.audit and any(report['counts'].get(s,0) for s in ('warn','fail')) else 0
    except KeyboardInterrupt:return 130
    except (OSError,ValueError,KeyError) as exc:
        parser.exit(2,f'axiom: {exc}\n')


if __name__=='__main__':
    raise SystemExit(main())
