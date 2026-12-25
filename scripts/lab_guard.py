"""One in-process owner per lab run. Import in the host runner. Never operates a VM by itself."""
import ctypes as ct
import datetime as dt
import json
import logging
import math
import shutil
import subprocess
import threading
import time
from pathlib import Path

INTERVAL = 30
MAX_GAP = 35


class Guard:
    def __init__(self, log, clock=time.monotonic, *, volumes=None, disks=None):
        self.volumes = {"c","d"} if volumes is None else set(volumes)
        self.keys = {"cpu"} | self.volumes | ({"disk0"} if disks is None else set(disks))
        if not self.volumes or not (self.keys-self.volumes-{"cpu"}):
            raise ValueError("missing storage")
        self.log, self.clock = log, clock
        self.lock = threading.RLock()
        self.reason, self.previous, self.last = None, set(), None
        self.preflight, self.monitor = [], None
        self.inflight = {}
        self.hot_count = 0
        self.paused_at = self.cool_since = None
        self.stopped = threading.Event()
        self.finish = threading.Event()

    def record(self, event, **values):
        with self.lock:
            try:
                self.log.write(json.dumps(dict(utc=dt.datetime.now(dt.timezone.utc).isoformat(),
                    monotonic=self.clock(), event=event, **values), ensure_ascii=False) + "\n")
                self.log.flush()
            except Exception:
                self.reason = self.reason or "log_failed"
                self.stopped.set()
                logging.exception("Guard log unavailable")
                raise

    def stop(self, why):
        with self.lock:
            if not self.reason:
                self.reason = why
                self.stopped.set()
                self.record("stop", reason=why, inflight=list(self.inflight))

    def sample(self, free, c_free, d_free, cpu, c, d, disk0):
        self.observe(free, {"c":c_free, "d":d_free}, {"cpu":cpu,"c":c,"d":d,"disk0":disk0})

    def capacity_ok(self, free, space):
        return free >= 3 and min(space.values()) >= 20

    def preflight_memory_ok(self, free):
        return free >= 8

    def observe(self, free, space, load):
        with self.lock:
            now = self.clock()
            window = None if self.last is None else now-self.last
            self.last = now
            valid = lambda x: type(x) in (int,float) and math.isfinite(x) and x >= 0
            if (set(space) != self.volumes or set(load) != self.keys or not valid(free)
                or not all(valid(x) for x in space.values())
                or not all(valid(x) and x<=100 for x in load.values())):
                self.stop("invalid_sample")
                return
            if window is not None and not INTERVAL-1 <= window <= MAX_GAP:
                self.stop("sampling_gap")
            elif not self.capacity_ok(free, space):
                self.stop("memory_or_capacity")
            hot = {k for k,v in load.items() if v > 85}
            if hot & self.previous:
                self.stop("two_windows_"+"_".join(sorted(hot & self.previous)))
            self.previous = hot
            if len(self.preflight) < 2:
                if not self.preflight_memory_ok(free) or hot or (window is not None and window < INTERVAL):
                    self.stop("preflight")
                self.preflight.append(now)
            self.record("sample", free=free, space=space, window=window, reason=self.reason, **load)

    def check(self):
        with self.lock:
            if self.monitor is not None and not self.monitor.is_alive():
                self.stop("monitor_exit")
            if self.last is not None and self.clock() - self.last > MAX_GAP:
                self.stop("stale")
            return (not self.reason and len(self.preflight) == 2
                    and self.preflight[1] - self.preflight[0] >= INTERVAL)

    def supplement(self, free, space, load):
        with self.lock:
            now = self.clock()
            if (set(load) != self.keys or set(space) != self.volumes or
                    any(type(v) not in (int,float) or not math.isfinite(v) or v < 0
                        for v in [free,*space.values(),*load.values()]) or max(load.values()) > 100):
                self.stop("invalid_supplement")
                return
            self.record("supplement",free=free,space=space,load=load)
            if not self.capacity_ok(free, space):
                self.stop("capacity")
                return
            peak = max(v for k,v in load.items() if k != "cpu")
            self.hot_count = self.hot_count+1 if peak > 85 else 0
            if self.paused_at is None and self.hot_count >= 3:
                self.paused_at = now
                self.record("busy_pause")
            if self.paused_at is not None:
                if now-self.paused_at >= 60:
                    self.stop("busy_timeout")
                elif peak >= 70:
                    self.cool_since = None
                elif self.cool_since is None:
                    self.cool_since = now
                elif now-self.cool_since >= 10 and self.check():
                    self.paused_at = self.cool_since = None
                    self.record("busy_resumed")

    def await_ready(self):
        while self.check() and self.paused_at is not None:
            if self.clock()-self.paused_at >= 60:
                self.stop("busy_timeout")
                break
            self.stopped.wait(.2)
        if not self.check():
            raise RuntimeError("guard stopped")

    def dispatch(self, step, args, start=subprocess.Popen):
        # A single subprocess for exactly one operation. No queued batches or hidden retries.
        with self.lock:
            if not self.check() or self.inflight or self.paused_at is not None:
                self.record("blocked", step=step, reason=self.reason or "not_ready")
                raise RuntimeError("guard blocked dispatch")
            self.record("dispatch", step=step)
            try:
                self.inflight[step] = start(args)
            except Exception:
                self.stop("dispatch_failed")
                raise
            return self.inflight[step]

    def complete(self, step):
        with self.lock:
            code = self.inflight[step].poll()
            if code is None:
                raise RuntimeError("transaction still running")
            del self.inflight[step]
            self.record("completed", step=step, code=code)
            if code != 0:
                self.stop("unexpected_exit_" + step)
            return code

    def start_monitor(self, reader):
        def run():
            try:
                while not self.finish.wait(INTERVAL):
                    self.observe(*reader())
            except Exception:
                logging.exception("Monitor failed")
                self.stop("monitor_error")
            finally:
                if not self.finish.is_set():
                    self.stop("monitor_exit")

        if self.monitor is not None or self.reason:
            raise RuntimeError("one monitor per run")
        self.monitor = threading.Thread(target=run, daemon=True)
        self.monitor.start()

    def close(self):
        self.finish.set()
        if self.monitor:
            self.monitor.join(5)
        self.stop("closed")



def resolve_roots(paths):
    import os
    roots = set()
    for path in paths:
        p = Path(path)
        if not p.is_absolute() or not p.is_dir() or p.resolve().drive != p.drive:
            raise ValueError("unresolved storage path")
        if any(x.is_junction() or x.is_symlink() or (x.parent != x and x.is_mount())
               for x in (p,*p.parents)):
            raise ValueError("redirected or mounted path")
        roots.add(p.drive.lower())
    if not roots or any(len(x)!=2 or not x[0].isalpha() or x[1]!=':' for x in roots):
        raise ValueError("only local drive letters supported")
    return sorted(roots)


def identity(letter):
    # A volume GUID plus the device number pins each drive across samples.
    # Reject spanned volumes, virtual mounts and ambiguous disk instances.
    from ctypes import wintypes as w
    k = ct.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = w.HANDLE
    guid = ct.create_unicode_buffer(100)
    root = letter+"\\"
    if not k.GetVolumeNameForVolumeMountPointW(root, guid, len(guid)):
        raise ct.WinError(ct.get_last_error())
    handle = k.CreateFileW("\\\\.\\"+letter,0,7,None,3,0,None)
    if handle == w.HANDLE(-1).value:
        raise ct.WinError(ct.get_last_error())
    class DiskExtent(ct.Structure):
        _fields_ = [("disk",w.DWORD),("offset",ct.c_int64),("length",ct.c_int64)]
    class Extent(ct.Structure):
        _fields_ = [("count",w.DWORD),("first",DiskExtent)]
    try:
        extent, n = Extent(), w.DWORD()
        if not k.DeviceIoControl(w.HANDLE(handle),0x00560000,None,0,ct.byref(extent),
                                 ct.sizeof(extent),ct.byref(n),None):
            raise ct.WinError(ct.get_last_error())
        if extent.count!=1 or n.value<32 or extent.first.length<=0:
            raise ValueError("ambiguous extent")
        return guid.value,extent.first.disk,extent.first.offset,extent.first.length
    finally:
        k.CloseHandle(w.HANDLE(handle))


def instances(layout,names):
    disks = {}
    for index in sorted({value[1] for value in layout.values()}):
        matching = [x for x in names if x.split(" ")[0]==str(index)]
        if len(matching)!=1:
            raise ValueError("missing/ambiguous physical counter")
        disks["disk"+str(index)] = matching[0]
    return disks


class Counters:
    class Value(ct.Structure):
        _fields_ = [("status", ct.c_uint32), ("number", ct.c_double)]

    @staticmethod
    def require(code):
        if code:
            raise OSError(f"PDH {code:#x}")

    def __init__(self,paths):
        self.paths = paths
        self.layout = self.mapping()
        self.volumes = {x[0] for x in self.layout}
        command = "@((Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk -ErrorAction Stop).Name)|ConvertTo-Json -AsArray -Compress"
        names = json.loads(subprocess.check_output(["pwsh","-NoProfile","-NonInteractive","-Command",command],
                                                  timeout=15,encoding="utf8",creationflags=subprocess.CREATE_NO_WINDOW))
        self.disks = instances(self.layout,names)
        self.pdh = ct.WinDLL("pdh")
        self.query = ct.c_void_p()
        self.require(self.pdh.PdhOpenQueryW(None,0,ct.byref(self.query)))
        self.handles = {}
        try:
            counters = {"memory":r"\Memory\Available MBytes","cpu":r"\Processor(_Total)\% Processor Time"}
            counters.update({v:fr"\LogicalDisk({v.upper()}:)\% Idle Time" for v in sorted(self.volumes)})
            counters.update({k:fr"\PhysicalDisk({name})\% Idle Time" for k,name in self.disks.items()})
            for key,path in counters.items():
                h = ct.c_void_p()
                self.require(self.pdh.PdhAddEnglishCounterW(self.query,path,0,ct.byref(h)))
                self.handles[key] = h
            self.require(self.pdh.PdhCollectQueryData(self.query))
        except Exception:
            self.close()
            raise

    def mapping(self):
        return {x:identity(x) for x in resolve_roots(self.paths)}

    def verify(self):
        if self.mapping()!=self.layout:
            raise RuntimeError("storage_changed")

    def read(self):
        self.verify()
        self.require(self.pdh.PdhCollectQueryData(self.query))
        values = {}
        for key,h in self.handles.items():
            v = self.Value()
            self.require(self.pdh.PdhGetFormattedCounterValue(h,0x200,None,ct.byref(v)))
            if v.status not in (0,1):
                raise OSError(f"invalid counter {v.status}")
            values[key] = v.number if key in ("cpu","memory") else 100-v.number
        space = {x[0]:shutil.disk_usage(x+"\\").free/2**30 for x in self.layout}
        return values.pop("memory")/1024,space,values

    def close(self):
        self.pdh.PdhCloseQuery(self.query)


def observe_host(paths, logfile):
    meter = Counters(paths)
    try:
        with Path(logfile).open("x",encoding="utf8") as out:
            guard = Guard(out,volumes=meter.volumes,disks=set(meter.disks))
            guard.record("read_only",volumes={k:v[1] for k,v in meter.layout.items()})
            for _ in range(10):
                time.sleep(INTERVAL)
                guard.observe(*meter.read())
                if not guard.reason:
                    continue
                raise RuntimeError(guard.reason)
            guard.record("finished",samples=10)
    finally:
        meter.close()


if __name__=="__main__":
    import sys
    try:
        observe_host(sys.argv[2:]+[Path(sys.argv[1]).parent],sys.argv[1])
    except Exception:
        logging.exception("read-only observation incomplete")
        raise SystemExit(2)
