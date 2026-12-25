"""R7.5 independent low-impact checks. No interactive or VM control operations."""
import argparse
import ctypes
import datetime as dt
import hashlib
import json
import logging
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
TOOLS = HERE.parent
sys.path.insert(0, str(TOOLS))
from lab_guard import Counters, Guard as LabGuard
from release_checks import run_steps, validate_ui

HOST_FIELDS = {"elevated", "adapters", "active", "defaults", "proxyEnabled", "proxyConfigured",
               "bfe", "timeService", "zone", "autoZone", "runtimeOverridePresent", "processes"}
STEPS = ("cmd_check", "cli_check", "offscreen")
KEYS = ("DOTNET_ROOT", "DOTNET_ROOT_X64", "CLAUDEZONE_DOTNET_ROOT", "PATH")
EXPECTED = "Runtime=portable Core=10.0.15 Desktop=10.0.15 x64"
FLAGS = 0x08000000 | 0x4000  # CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS


def require(test, cause):
    if not test:
        raise RuntimeError(cause)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest().upper()


def verify(root, manifest_hash):
    mf = root / "MANIFEST-SHA256.txt"
    require(digest(mf) == manifest_hash.upper(), "manifest_changed")
    seen = set()
    for line in mf.read_text(encoding="utf-8-sig").splitlines():
        h, name = line.split("  ", 1)
        path = root / name
        require(path.resolve().is_relative_to(root) and path not in seen and digest(path) == h, "payload_changed")
        seen.add(path)
    actual = {x for x in root.rglob("*") if x.is_file() and x != mf}
    require(actual == seen and root / "host73" / "ClaudeZone.UiTests.dll" in seen, "file_set")
    return len(seen)


def child_environment(temp, source):
    child = dict(source, TEMP=str(temp), TMP=str(temp), PYTHONDONTWRITEBYTECODE="1",
                 DOTNET_BUNDLE_EXTRACT_BASE_DIR=str(temp / "bundle"))
    flags = {k: dict(present=k in source, inherited=child.get(k)==source.get(k)) for k in KEYS}
    require(all(f["inherited"] for f in flags.values()), "runtime_override")
    return child, flags


def low_memory():
    """Use Windows' current low-memory signal, not a reservation for a guest OS."""
    from ctypes import wintypes as w
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateMemoryResourceNotification
    create.argtypes, create.restype = [w.DWORD], w.HANDLE
    query = kernel.QueryMemoryResourceNotification
    query.argtypes, query.restype = [w.HANDLE, ctypes.POINTER(w.BOOL)], w.BOOL
    handle = create(0)  # LowMemoryResourceNotification
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        active = w.BOOL()
        if not query(handle, ctypes.byref(active)):
            raise ctypes.WinError(ctypes.get_last_error())
        return bool(active.value)
    finally:
        kernel.CloseHandle(w.HANDLE(handle))


class HostGuard(LabGuard):
    """Read-only desktop probes need space for temporary files and screenshots only."""
    def __init__(self, *args, output_drive, **kwargs):
        super().__init__(*args, **kwargs)
        self.output_drive = output_drive
        if output_drive not in self.volumes:
            raise ValueError("unmonitored output volume")

    def capacity_ok(self, free, space):
        return space[self.output_drive] >= 0.5 and not low_memory()

    def preflight_memory_ok(self, free):
        # capacity_ok already checks the OS signal for every sample, including startup.
        return True


def snapshot(env):
    raw = subprocess.run(["pwsh.exe", "-NoProfile", "-NonInteractive", "-File", str(HERE / "state.ps1")],
                         env=env, capture_output=True, encoding="utf8", timeout=25, creationflags=FLAGS)
    require(raw.returncode == 0 and not raw.stderr, "snapshot_failed")
    result = json.loads(raw.stdout)
    require(set(result) == HOST_FIELDS and result["elevated"] is False and result["processes"] == 0,
            "host_not_ready")
    return result


def passed(data, records):
    stopped = [i for i,x in enumerate(records) if x["event"] == "stop"]
    if len(stopped)!=1:
        return False
    n = stopped[0]
    sent = [x["step"] for x in records if x["event"] == "dispatch"]
    done = [(x["step"],x["code"]) for x in records if x["event"] == "completed"]
    return (data["preflight"] and not data["errors"] and data["clean"] and data["joined"]
            and data["before"] and data["before"]==data["after"]
            and records[n]["reason"]=="closed" and not records[n]["inflight"]
            and not any(x["event"]=="dispatch" for x in records[n:])
            and sent==list(STEPS) and done==[(s,0) for s in STEPS]
            and list(data["results"])==list(STEPS)
            and all(v["valid"] and not v["timeout"] and v["code"]==0 for v in data["results"].values())
            and data["observations"]>0)


def controlled(guard, meter, name, args, env, output, data, root):
    guard.await_ready()
    meter.verify()
    require(guard.check(), "guard_not_ready")
    def launch(cmd):
        return subprocess.Popen(cmd, env=env, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                creationflags=FLAGS)
    p = guard.dispatch(name,args,launch)
    row = data["results"][name] = dict(pid=p.pid, pidKind="cmd wrapper" if name=="cmd_check" else "direct",
        timeout=False, valid=False, start=dt.datetime.now().astimezone().isoformat())
    out = err = b""
    try:
        out, err = p.communicate(timeout=60)
    except subprocess.TimeoutExpired:
        row["timeout"] = True
        guard.stop("timeout")
        p.kill()
        out, err = p.communicate(timeout=5)
        raise
    finally:
        for suffix, payload in [('out',out),('err',err)]:
            with (output.parent / (name+'.'+suffix)).open('xb') as f:
                f.write(payload)
        if p.poll() is not None:
            row["code"] = guard.complete(name)
            row["end"] = dt.datetime.now().astimezone().isoformat()
    require(row["code"]==0 and not err and guard.check(), "step_failed")
    if name=="offscreen":
        info = validate_ui(output, "0.1.1", data["commit"])
        row.update(commit=info["commit"],frames=len(info["frames"]),checks=len(info["checks"]))
    else:
        require(out.decode("utf8").strip()==EXPECTED,"runtime_result")
        row.update(result=EXPECTED)
    row["valid"]=True
    return True


def identity(temp):
    chain = [temp, *temp.parents]
    require(temp.is_absolute() and temp.name == '_tmp' and temp.parent not in (Path.home(),Path(temp.anchor))
            and all(x.is_dir() and not x.is_symlink() and not x.is_junction()
                    and not (x.lstat().st_file_attributes & 1024) for x in chain), 'untrusted_path')
    return [(s.st_dev,s.st_ino) for s in (x.stat() for x in chain)]


def cleanup(temp, run, guard, registered):
    require(identity(temp) == registered, 'temp_identity')
    require(temp.parent==run and temp.name=="_tmp" and temp.resolve()==run/"_tmp"
            and not temp.is_junction() and not temp.is_symlink(), "unsafe_temp")
    paths=list(temp.rglob("*"))
    require(all(not x.is_junction() and not x.is_symlink() and x.resolve().is_relative_to(temp) for x in paths),
            "temp_link")
    guard.record("cleanup_preview",count=len(paths),bytes=sum(x.stat().st_size for x in paths if x.is_file()))
    require(identity(temp) == registered, "changed_identity")
    shutil.rmtree(temp)
    return not temp.exists()


def monitor_paths(folder, temp, root=TOOLS):
    # Keep monitoring the permanent parent through cleanup. The private child is on that same volume.
    require(temp == folder/"_tmp" and temp.resolve()==temp and temp.is_dir()
            and not temp.is_junction() and not temp.is_symlink() and not temp.is_mount(), "temp_volume")
    return [root,HERE,folder,Path(os.environ["SystemRoot"])]


def run(parent, manifest_hash, package=TOOLS):
    root=package.absolute()
    require(root.is_dir() and all(not p.is_symlink() and not p.is_junction() for p in [root,*root.parents]), "package_path")
    root=root.resolve()
    require(not ctypes.windll.shell32.IsUserAnAdmin(), "ordinary_user_required")
    parent=parent.absolute()
    require(all(not part.is_symlink() and not part.is_junction() for part in [parent,*parent.parents]),"linked_parent")
    parent=parent.resolve()
    require(parent.is_dir() and not parent.is_relative_to(root), "output_parent")
    folder=parent/("Native-"+dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f"))
    folder.mkdir()
    print(folder,flush=True)
    output=folder/"screens"
    temp=folder/"_tmp"
    temp.mkdir()
    temp_id = identity(temp)
    env,inherit=child_environment(temp,os.environ)
    data=dict(preflight=False,clean=False,joined=False,before=None,after=None,errors=[],results={},
              observations=0,environment=inherit,manifest=manifest_hash,mode="native-readonly")
    trace=folder/"events.jsonl"
    def fail(phase,error):
        data["errors"].append([phase,type(error).__name__])
        logging.error("failed %s %s",phase,type(error).__name__)
    paths=monitor_paths(folder,temp,root)
    with trace.open("x",encoding="utf8") as log:
        guard=LabGuard(log)  # Records early errors before the storage topology is known.
        primary=fast=thread=None
        finish=threading.Event()
        try:
            data["before"]=snapshot(env)
            primary=Counters(paths)
            guard=HostGuard(log, volumes=primary.volumes, disks=set(primary.disks), output_drive=folder.drive[0].lower())
            guard.record("native_desktop", memory="Windows LowMemoryResourceNotification", output_min_mib=512)
            guard.record("topology",volumes={k:v[1] for k,v in primary.layout.items()})
            guard.start_monitor(primary.read)
            for _ in range(150):
                if guard.stopped.wait(.5) or guard.check():
                    break
            require(guard.check(),"preflight")
            data["preflight"]=True
            fast=Counters(paths)
            require(primary.layout==fast.layout,"storage_changed")
            def monitor():
                try:
                    while not finish.wait(1):
                        free,space,load=fast.read()
                        guard.supplement(free,space,load)
                        data["observations"]+=1
                except Exception as exc:
                    fail("supplement",exc)
                    guard.stop("supplement_failed")
            thread=threading.Thread(target=monitor,daemon=True)
            thread.start()
            data["verified"]=verify(root,manifest_hash)
            provenance = (root/"DEPENDENCY-SOURCES.txt").read_text(encoding="utf-8-sig").splitlines()
            commits = [v.split(":",1)[1].strip() for v in provenance if v.startswith("GitCommit ")]
            require(len(commits)==1 and len(commits[0])==40,"commit")
            data["commit"]=commits[0][:8]
            ui=temp/"probe"
            ui.mkdir()
            for p in [*(root/"host73").glob("ClaudeZone.UiTests.*"),root/"app/ClaudeZone.App.dll",root/"app/ClaudeZone.Core.dll",*(root/"app").glob("YamlDotNet.dll")]:
                shutil.copyfile(p,ui/p.name)
                require(digest(p)==digest(ui/p.name),"probe_copy")
            commands=[[str(Path(os.environ["SystemRoot"])/"System32/cmd.exe"),"/d","/c",r".\启动-ClaudeZone桌面端.cmd","--check"],
                      [str(root/"ClaudeZone.Cli.exe"),"desktop-check"],
                      [str(root/"runtime/dotnet.exe"),str(ui/"ClaudeZone.UiTests.dll"),str(output)]]
            run_steps(guard, zip(STEPS,commands,strict=True),
                      lambda name,args: controlled(guard,primary,name,args,env,output,data,root))
        except Exception as exc:
            guard.stop("run_failure")
            fail("run",exc)
        finally:
            try:
                if data["before"]:
                    data["after"]=snapshot(env)
            except Exception as exc:
                fail("after",exc)
            try:
                if not guard.inflight:
                    data["clean"]=cleanup(temp,folder,guard,temp_id)
                if primary:
                    primary.verify()
                if data["preflight"]:
                    require(guard.check(),"late_alarm")
            except Exception as exc:
                fail("cleanup",exc)
            finish.set()
            if thread:
                thread.join(5)
            guard.close()
            data["joined"]=bool(thread and not thread.is_alive() and guard.monitor and not guard.monitor.is_alive())
            if primary and not (guard.monitor and guard.monitor.is_alive()):
                primary.close()
            if fast and not (thread and thread.is_alive()):
                fast.close()
    records=[json.loads(z) for z in trace.read_text(encoding="utf8").splitlines()]
    data["automatic_checks_passed"]=bool(passed(data,records))
    data["visual_review"]="pending"
    (folder/"result.json").write_text(json.dumps(data,indent=2),encoding="utf8")
    files=sorted(p for p in folder.rglob("*") if p.is_file() and not p.is_relative_to(temp))
    (folder/"SHA256.txt").write_text("".join(digest(p)+"  "+p.relative_to(folder).as_posix()+"\n" for p in files),encoding="utf8")
    return 0 if data["automatic_checks_passed"] else 2


if __name__=="__main__":
    try:
        parser=argparse.ArgumentParser()
        parser.add_argument("output_parent",type=Path)
        parser.add_argument("manifest_sha256")
        parser.add_argument("--package",type=Path,default=TOOLS,help="Installed R7.5 folder (default: bundled package)")
        options=parser.parse_args()
        raise SystemExit(run(options.output_parent,options.manifest_sha256,options.package))
    except Exception as exc:
        logging.error("Checks incomplete: %s",type(exc).__name__)
        raise SystemExit(2)
