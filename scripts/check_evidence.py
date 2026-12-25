"""Read-only replay of B01-B16, with fixed assertion names. Does not run submitted programs."""
import argparse, datetime as dt, hashlib, json, logging
from pathlib import Path
from release_checks import check_network, check_result, require, strict_json


def replay(folder, version, commit, start, end):
    plan = strict_json(Path(__file__).with_name('evidence-schema.json').read_bytes())
    require(list(plan)==[f'B{i:02}' for i in range(1,17)],'group set')
    require(start.tzinfo and end.tzinfo and start <= end, 'time window')
    def read(name):
        p = folder / name
        require(p.is_file() and not p.is_symlink() and not p.is_junction() and p.resolve().parent==folder.resolve(), 'input path')
        return p.read_bytes()
    count=0
    for group,(name,expected) in plan.items():
        raw=read(name)
        row=check_result(raw,group,version,commit,expected,start,end)
        if group=='B01':
            sysdata=strict_json(read('EV-B01-net-sys.json'))
            require(start <= dt.datetime.fromisoformat(sysdata['capturedAt']) <= end,'stale network data')
            check_network(row['data'],sysdata)
        count+=len(expected)
        print(json.dumps(dict(group=group,records=len(expected),sha256=hashlib.sha256(raw).hexdigest())))
    print(json.dumps(dict(records=count,scope='schema only; B01 network cross-checked; B17 excluded')))


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('folder',type=Path)
    for option in ('version','commit','start','end'):
        p.add_argument('--'+option,required=True,type=dt.datetime.fromisoformat if option in ('start','end') else str)
    try:
        replay(**vars(p.parse_args()))
    except Exception:
        logging.exception('evidence rejected; stopping')
        raise SystemExit(2)
