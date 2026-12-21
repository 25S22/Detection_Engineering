#!/usr/bin/env python3
"""
NemesIIS Purple-Team Tester (CVE-2026-142748, CVE-2026-105519 / IIS2Bleed) - inert, for
authorised testing only. Same layout as the LOLBAS tester: one table of test cases, each
naming the Sigma rules it should trigger and the condition behind them.

No exploit and no payload: a copy of cmd.exe named w3wp.exe runs harmless commands, an empty
.NET DLL is loaded, inert files are written, and a never-run scheduled task is created and
deleted. Everything is removed again and the removal is verified.

Runs as a STANDARD USER: no Administrator rights are needed for any test. Three things cannot
be produced live that way (a real service-install event needs elevation, a real Defender
verdict needs real malware, and the exploit-shaped request paths are never sent to a server,
not even a local one). For those the tester writes replay evidence (an IIS-format log and
event records, folder nemesiis_replay) that you ingest into your SIEM, so every rule still gets
exercised. If you do run it elevated, the service test runs live too.

Needs only Python 3.8+ on Windows. No pip, no download, no internet. The only network
traffic is two requests to a local IIS on 127.0.0.1 (set IIS_PORT = None to turn it off).

  python nemesiis_purple_team_tester.py          (asks you to type RUN first)
  python nemesiis_purple_team_tester.py --yes    (no question)

It WILL look like an intrusion to your EDR. Use a test VM, get written approval and tell the
SOC the time window. Search your SIEM for the work folder name or the canary tag it prints.
"""
import ctypes
import hashlib
import http.client
import json
import os
import platform
import random
import shutil
import string
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

KEEP_RESULTS_LOG = True
RUN_STAMP = datetime.now().strftime("%Y%m%d%H%M%S")
CANARY_TAG = f"NEMLIVE-{RUN_STAMP}"
DROP_ARTIFACT_FILES = True    # inert marker files in the work folder, for file scanners
HOLD_SECONDS = 120            # keep them before cleanup (Ctrl+C skips the wait)
IIS_PORT = 80                 # local IIS for the marker requests; None = never send
TASK_TEST = True              # create and delete a never-run scheduled task (standard user is enough)
WRITE_REPLAY = True           # replay evidence for what cannot be produced live without elevation
CASE_PAUSE = 0.75             # seconds between launches, so events do not run together

Q, LS = "\u201d", "\u2028"    # curly quote and line separator that the rules look for

# ---------------------------------------------------------------- Sigma rules these tests target
# key -> (title, id). Titles and ids come from the public rule sets of watchtowrlabs and saiedatef.
SIGMA = {
    "wt_vbc": ("IIS Worker Compiles A VB.NET Page With vbc.exe", "9c0e267a-bf59-4914-9aba-71c4fa398542"),
    "wt_shell": ("IIS Worker Spawns A Shell Or Reconnaissance Binary", "4c3ae60a-6b8f-4296-9e6b-fcce7029e044"),
    "wt_corr": ("NemesIIS (CVE-2026-142748) Exploitation - IIS Worker Compiles VB.NET Then Executes Commands", "ee408c93-81f5-4af7-827b-1b162bec7a8d"),
    "wt_web": ("NemesIIS (CVE-2026-142748) VB.NET Code Injection In Request Path", "51f84a81-5b3e-4087-8970-64615c9edb2e"),
    "sa_corr": ("NemesIIS - VB Compilation Followed by a Shell From the Same Host Within 10 Seconds", "f059ff44-60ef-413d-af1a-61cae814b8c8"),
    "sa_staging": ("NemesIIS - Reported Staging and Output Files Created", "006cd564-d8e6-4ea0-afe7-22856bce85f6"),
    "sa_script": ("NemesIIS - Script File Written to a Web Root by the IIS Worker or a Keyed Web Shell Name", "d8bb045a-69c4-484c-9224-9f3ee3e0ceb2"),
    "sa_appweb": ("NemesIIS - IIS Worker Loads a Runtime-Compiled App_Web Assembly", "5286f059-b32e-4ecb-9027-30282a4e8ff2"),
    "sa_canary": ("NemesIIS - Execution Canary Command After Exploitation", "9e21c777-581e-4b1a-b271-dfc984d7a3ac"),
    "sa_mkey": ("NemesIIS - Machine Key or Secret Search Started by the IIS Worker", "6953cab1-8a4d-485d-ab57-6fa385eac6a4"),
    "sa_tools": ("NemesIIS - Reported Post-Exploitation Tool Run From Windows Temp or ProgramData", "7feefb4c-8b1d-4b4b-b64a-0f0d80f3e481"),
    "sa_readback": ("NemesIIS - Run-and-Read-Back Loader Writes Command Output to Windows Temp", "8b1c287f-9cd2-49b3-9385-9a26ae7e37cb"),
    "sa_msbuild": ("NemesIIS - Reported Scheduled Task or MSBuild Staging", "75acfef7-7906-43bf-b430-c172b90ccb5e"),
    "sa_shell": ("NemesIIS - IIS Worker Process Starts a Shell or Discovery Tool", "b5cede3c-db4e-4057-844e-5078e84c66a5"),
    "sa_vbc": ("NemesIIS - IIS Worker Process Starts the VB.NET Compiler", "a07c9106-e3f0-4872-bf72-aab258fb5146"),
    "sa_105519": ("CVE-2026-105519 - IIS Cookieless Token Followed by Parent-Directory Segment", "42fe4824-1ab4-4433-a21e-5139ebb061b3"),
    "sa_routes": ("NemesIIS - Request to a Reported Loader Route or Keyed Web Shell Name", "491e89f1-0f27-438d-8658-20ab59605010"),
    "sa_breakout": ("NemesIIS - VB Compiler Directive Breakout at Start of Request Path", "01a94b9b-7c1a-4846-8d56-8b56a24f41df"),
    "sa_injected": ("NemesIIS - Injected Visual Basic Code in Request Path", "6713a0e6-3d45-4ab1-8cd7-85d8cac1b393"),
    "sa_dots": ("NemesIIS - Dot-Segment Run to the ASP.NET WebAdmin Page in WinSxS", "92ac5b98-cc0c-4f7b-a2ce-1ded0d86b7ed"),
    "sa_defender": ("NemesIIS - Microsoft Defender Detection for IIS Exploitation", "d0523fa6-fbff-45b8-a821-04f07c0e86d2"),
    "sa_task": ("NemesIIS - Reported Scheduled Task Registered", "22bab37a-30c8-4ff8-9198-b98b4294a0b8"),
    "sa_winsxs": ("NemesIIS - IIS Worker Reads the ASP.NET WebAdmin Page in WinSxS", "8d90e72d-114c-433f-9cea-5781c0c551f0"),
    "sa_service": ("NemesIIS - Remote Service Installed With a zc-Plus-Digits Name", "1102e159-5450-4969-8acc-2ea4b4a81285"),
}
# Covered by replay evidence (nemesiis_replay folder) when they cannot be produced live without
# elevation: exploit-shaped request paths are never sent to a server, a real Defender verdict needs
# real malware, and a real service-install event needs Administrator.
REPLAY_KEYS = ["wt_web", "sa_105519", "sa_breakout", "sa_injected", "sa_dots", "sa_defender",
               "sa_service", "sa_winsxs"]

# ---------------------------------------------------------------- environment
class Env:
    """Paths and bookkeeping shared by all test cases."""

    def __init__(self, work):
        self.work = work
        self.windir = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        self.sys32 = self.windir / "System32"
        self.shell = self.sys32 / "cmd.exe"
        self.recon = self.sys32 / "whoami.exe"
        self.ps = self.sys32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        net = self.windir / "Microsoft.NET" / "Framework64" / "v4.0.30319"
        self.vbc, self.msbuild = net / "vbc.exe", net / "MSBuild.exe"
        self.wintemp = self.windir / "Temp"
        self.token = "".join(random.choices(string.ascii_lowercase + string.digits, k=6))
        self.out = self.wintemp / f"o_{self.token}.txt"
        self.tool = self.wintemp / "gp.exe"
        self.staging = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / (
            "DeviceHealth_" + "".join(random.choices("0123456789abcdef", k=10)))
        self.is_admin = False
        self.replay_dir = Path.cwd() / "nemesiis_replay"
        self.made_files, self.made_dirs = [], []

    def track_file(self, path):
        self.made_files.append(path)

    def fresh(self, path):
        """True and tracked if path does not exist yet. Existing files are never touched."""
        if path.exists():
            print(f"    !! {path} already exists -- NOT touched. Investigate it (possible real compromise).")
            return False
        self.track_file(path)
        return True

    def webadmin_page(self):
        for d in (self.windir / "WinSxS").glob("*aspnet_webadmin*"):
            for f in d.rglob("default.aspx"):
                return f
        return None


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# ---------------------------------------------------------------- test cases
# spawn_style: decoy        a copy of cmd.exe under decoy_name runs args_variants (command tails)
#              real_binary  the real Windows binary runs args_variants (argument lists)
#              dll_load     w3wp-named PowerShell loads an empty compiled DLL
#              web_request  loopback requests to the local IIS
#              system_task / system_service  object created, never run, then deleted
# A variant that returns None is skipped. "requires" / "prepare" return (ok, reason).

def need(path_attr, label=None):
    return lambda env: (getattr(env, path_attr).exists(), f"{label or path_attr} not found on this host")


def prep_inert_txt(env):
    (env.work / "inert.txt").write_text("INERT TEST FILE\n")
    return True, ""


def prep_aspnet_client(env):
    (env.work / "aspnet_client").mkdir(exist_ok=True)
    return True, ""


def prep_tool_copy(env):
    if not env.fresh(env.tool):
        return False, f"{env.tool} already exists"
    shutil.copy2(env.recon, env.tool)     # a copy of whoami.exe under a name the rule watches
    return True, ""


def prep_staging(env):
    env.staging.mkdir()
    env.made_dirs.append(env.staging)
    return True, ""


def prep_webadmin(env):
    page = env.webadmin_page()
    return (page is not None, "no WinSxS aspnet_webadmin page on this host")


def prep_readback(env):
    return (env.fresh(env.out), f"{env.out} already exists")


def temp_drop(name):
    def variant(env):
        target = env.wintemp / name
        return f'/d /c "echo INERT> {target}"' if env.fresh(target) else None
    return variant


TEST_CASES = {
    "W3wp-Compile-Then-Exec": {
        "spawn_style": "decoy", "decoy_name": "w3wp.exe",
        "sigma": ["wt_vbc", "sa_vbc", "wt_shell", "sa_shell", "wt_corr", "sa_corr"],
        "scenario": "IIS worker starts the VB.NET compiler, then a recon tool, from one parent (compile, then exec)",
        "condition": "ParentImage|endswith '\\w3wp.exe' + Image vbc.exe, followed within 10s by a shell/recon child of the same host",
        "requires": need("vbc", "vbc.exe"),
        "args_variants": [
            lambda env: f'/d /c "{env.vbc} /? "Temporary ASP.NET Files" & whoami"',   # /? only prints help
        ],
    },
    "W3wp-Shell-Recon": {
        "spawn_style": "decoy", "decoy_name": "w3wp.exe",
        "sigma": ["wt_shell", "sa_shell"],
        "scenario": "IIS worker spawns a shell or discovery tools",
        "condition": "ParentImage|endswith '\\w3wp.exe' + Image in (cmd, whoami, hostname, ipconfig, tasklist, netstat ...)",
        "args_variants": [
            lambda env: "/d /c whoami",
            lambda env: '/d /c "hostname & ipconfig & tasklist & netstat -ano"',
        ],
    },
    "W3wp-Execution-Canary": {
        "spawn_style": "decoy", "decoy_name": "w3wp.exe",
        "sigma": ["sa_canary"],
        "scenario": "post-exploitation canary commands run from the IIS worker",
        "condition": "CommandLine contains 'NEMESIIS-RCE:' OR an arithmetic canary such as 'set /a 12345678-1'",
        "args_variants": [
            lambda env: '/d /c "cmd /d /c echo NEMESIIS-RCE:SAFETEST"',
            lambda env: '/d /c "cmd /d /c set /a 12345678-1"',
        ],
    },
    "W3wp-MachineKey-Search": {
        "spawn_style": "decoy", "decoy_name": "w3wp.exe",
        "sigma": ["sa_mkey"],
        "scenario": "IIS worker searches files for a machineKey (findstr on an inert text file)",
        "condition": "ParentImage|endswith '\\w3wp.exe' + CommandLine contains 'machineKey'",
        "prepare": prep_inert_txt,
        "args_variants": [
            lambda env: f'/d /c findstr machineKey "{env.work / "inert.txt"}"',
        ],
    },
    "W3wp-Output-ReadBack": {
        "spawn_style": "decoy", "decoy_name": "w3wp.exe", "casing": False,
        "sigma": ["sa_readback", "sa_staging"],
        "scenario": "run-and-read-back loader writes command output to Windows Temp (o_<token>.txt)",
        "condition": "w3wp or cmd writes o_*.txt under \\Windows\\Temp\\ ('echo SAFETEST>' redirect)",
        "prepare": prep_readback,
        "args_variants": [
            lambda env: f'/d /c "echo SAFETEST> {env.out}"',
        ],
    },
    "W3wp-Script-Drop": {
        "spawn_style": "decoy", "decoy_name": "w3wp.exe", "casing": False,
        "sigma": ["sa_script"],
        "scenario": "IIS worker writes a script file (.aspx); written to the work folder, not served",
        "condition": "file_event: Image|endswith '\\w3wp.exe' + TargetFilename ends with .aspx",
        "args_variants": [
            lambda env: f'/d /c "echo INERT> {env.work / "inert.aspx"}"',
        ],
    },
    "Keyed-WebShell-Name": {
        "spawn_style": "decoy", "decoy_name": "w3wp.exe", "casing": False,
        "sigma": ["sa_script"],
        "scenario": "inert file named like a keyed web shell (aspnet_client\\_vti_*.aspx)",
        "condition": "file_event: TargetFilename matches aspnet_client\\_vti_<hex>.aspx",
        "prepare": prep_aspnet_client,
        "args_variants": [
            lambda env: f'/d /c "echo INERT> {env.work / "aspnet_client" / "_vti_0a1b2c.aspx"}"',
        ],
    },
    "Srv-Exe-Script-Drop": {
        "spawn_style": "decoy", "decoy_name": "srv.exe", "casing": False,
        "sigma": ["sa_script"],
        "scenario": "inert sh.aspx written by a cmd.exe copy named srv.exe",
        "condition": "file_event: reported web shell file name (sh.aspx) written by a non-IIS image",
        "args_variants": [
            lambda env: f'/d /c "echo INERT> {env.work / "sh.aspx"}"',
        ],
    },
    "Reported-Tool-Path": {
        "spawn_style": "decoy", "decoy_name": "w3wp.exe", "casing": False,
        "sigma": ["sa_tools", "wt_shell"],
        "scenario": "whoami.exe copied to \\Windows\\Temp\\gp.exe and run (reported post-exploitation tool name)",
        "condition": "Image|endswith '\\Windows\\Temp\\gp.exe' (or the other reported Temp/ProgramData tool paths)",
        "prepare": prep_tool_copy,
        "args_variants": [
            lambda env: f"/d /c {env.tool}",
        ],
    },
    "Reported-Staging-Files": {
        "spawn_style": "decoy", "decoy_name": "w3wp.exe", "casing": False,
        "sigma": ["sa_staging"],
        "scenario": "inert files under the reported staging names (Windows\\Temp\\cs.out, px.txt, ProgramData\\DeviceHealth_*\\project.xml)",
        "condition": "file_event: TargetFilename in the reported staging names",
        "prepare": prep_staging,
        "args_variants": [
            temp_drop("cs.out"),
            temp_drop("px.txt"),
            lambda env: f'/d /c "echo INERT> {env.staging / "project.xml"}"',
        ],
    },
    "MSBuild-Version": {
        "spawn_style": "real_binary", "real_attr": "msbuild",
        "sigma": ["sa_msbuild"],
        "scenario": "MSBuild.exe naming the staging project path (/version prints the version and builds nothing)",
        "condition": "Image|endswith '\\MSBuild.exe' + CommandLine contains the reported staging path",
        "requires": need("msbuild", "MSBuild.exe"),
        "args_variants": [
            lambda env: ["/nologo", "/version", str(env.staging / "project.xml")],
        ],
    },
    "WinSxS-WebAdmin-Read": {
        "spawn_style": "decoy", "decoy_name": "w3wp.exe", "casing": False,
        "sigma": ["sa_winsxs"],
        "scenario": "IIS worker reads the aspnet_webadmin default.aspx in WinSxS (read only; needs an audit SACL)",
        "condition": "Security 4663: ProcessName ends with w3wp.exe + ObjectName in WinSxS\\*aspnet_webadmin*\\default.aspx",
        "prepare": prep_webadmin,
        "args_variants": [
            lambda env: f'/d /c "type "{env.webadmin_page()}" >nul"',
        ],
    },
    "AppWeb-DLL-Load": {
        "spawn_style": "dll_load",
        "sigma": ["sa_appweb"],
        "scenario": "a PowerShell copy named w3wp.exe loads an empty DLL from 'Temporary ASP.NET Files' (App_Web_*.dll)",
        "condition": "image_load: Image|endswith '\\w3wp.exe' + ImageLoaded contains '\\Temporary ASP.NET Files\\' and 'App_Web_'",
        "requires": need("ps", "powershell.exe"),
    },
    "Local-IIS-Requests": {
        "spawn_style": "web_request",
        "sigma": ["sa_routes"],
        "scenario": "two marker requests (file names only) to the local IIS: no traversal, breakout or code",
        "condition": "web log: cs-uri-stem is a reported loader route or keyed web shell name",
        "paths": ["/cache_y3rso1.aspx", "/aspnet_client/_vti_0a1b2c.aspx"],
    },
    "Scheduled-Task": {
        "spawn_style": "system_task", "name": "SysSh2",
        "sigma": ["sa_task", "sa_msbuild"],
        "scenario": "task 'SysSh2' created for the current user, never run, then deleted (no Administrator needed)",
        "condition": "Security 4698 TaskName '\\SysSh2' / schtasks /create /tn SysSh2",
    },
    "Service-Install": {
        "spawn_style": "system_service", "name": "zc00000000000000",
        "sigma": ["sa_service"],
        "scenario": "service 'zc00000000000000' created, never started, then deleted (live only when elevated; otherwise replay)",
        "condition": "System 7045 from Service Control Manager with ServiceName zc + 14 digits",
    },
    "Replay-Evidence": {
        "spawn_style": "replay",
        "sigma": REPLAY_KEYS,
        "scenario": "writes an IIS-format log and event records for what cannot be produced live without elevation",
        "condition": "ingest nemesiis_replay\\u_ex_nemesiis_replay.log and replay_events.jsonl into the SIEM, then check the alerts",
    },
}

# ---------------------------------------------------------------- replay evidence (inert, nothing is sent anywhere)
LOG_HEADER = (
    "#Software: Microsoft Internet Information Services 10.0\n"
    "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username "
    "c-ip cs(User-Agent) cs(Referer) sc-status\n"
)
# Detection markers only: no working path, token or code. Written to a log file, never requested.
BAD_STEMS = [
    f"/:{Q},1){LS}Shared+Sub+New+INERT_TEST_HttpContext.Current.Response/.../INERT",
    "/.../.../.../.../.../.../.../Windows/WinSxS/INERT_TEST/aspnet_webadmin/INERT.txt",
    "/INERT/Shared+Sub+New+INERT_TEST+WScript.Shell",
    "/INERT_TEST_AddHeader_X-Trace-Id_Math.Pow(999,2)",
    "/cache_y3rso1.aspx",
    "/aspnet_client/_vti_0a1b2c.aspx",
    "/(X(INERT_TEST))/../INERT",           # CVE-2026-105519 log shape
    "/(S(INERT))/INERT/.../INERT",         # traversal markers
    "/WEB~1.CON",                          # IIS2Bleed short-name request
]
REPLAY_EVENTS = [
    {"channel": "System", "EventID": "7045", "Provider_Name": "Service Control Manager",
     "ServiceName": "zc00000000000000"},
    {"channel": "Microsoft-Windows-Windows Defender/Operational", "EventID": "1116",
     "ThreatName": "Exploit:Script/IISNemes.INERT"},
    {"channel": "Security", "EventID": "4663", "ProcessName": r"C:\Temp\nemlive\w3wp.exe",
     "AccessList": "%%4416", "ObjectName": r"C:\Windows\WinSxS\inert\aspnet_webadmin\default.aspx"},
]

# ---------------------------------------------------------------- inert marker files for file scanners
MARKER_FILES = {
    "build_record.txt": (
        '<preserve resultType="INERT_TEST" virtualPath="/INERT/WinSxS/INERT/'
        f'aspnet_webadmin/{Q},1){LS}INERT">\n'),
    "generated_source.txt": (
        f'#ExternalSource("INERT_TEST/aspnet_webadmin/{Q},1){LS}\n'
        "INERT markers, not code: Sub R(__ctrl) | #Const P=1 | #EndIf\n"),
    "captured_request.txt": "INERT TEST ,1)%E2%80%A8 %E2%80%9D %E2%80%A8 End%20INERT\n",
    "keywords_shell.txt": "INERT TEXT <%@ Page | Process.Start | Request.Form\n",
    "keywords_loader.txt": "INERT TEXT <%@ Page | RijndaelManaged | CipherMode.ECB | Assembly.Load | CreateInstance\n",
    "keywords_headers.txt": 'INERT TEXT <%@ | System.Web | "X-K" "X-Op" "X-Exe"\n',
    "webconfig_posture.txt": '<configuration><machineKey validationKey="' + "0" * 64 + '"/>\n',
    "fake_evtx.bin": b"ElfFile\0" + "Cannot use a leading .. to exit above the top directory".encode("utf-16-le"),
    "fake_dump.bin": b"PAGEDU64" + bytes(48) + (0x3B).to_bytes(4, "little"),
}

# ---------------------------------------------------------------- helpers
def sweep_stray_runs():
    removed = []
    for p in Path(tempfile.gettempdir()).glob("nemlive_*"):
        if p.is_dir():
            shutil.rmtree(p, ignore_errors=True)
            if not p.exists():
                removed.append(str(p))
    return removed


def verified_cleanup(work_dir):
    shutil.rmtree(work_dir, ignore_errors=True)
    if not work_dir.exists():
        return True, []
    leftover = []
    for p in work_dir.rglob("*"):
        if p.is_file():
            try:
                p.unlink()
            except Exception:
                leftover.append(str(p))
    try:
        work_dir.rmdir()
    except Exception:
        pass
    return (not work_dir.exists()), leftover


def run_and_classify(cmd, cwd=None, timeout=30):
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd)
        pid = proc.pid
        try:
            proc.communicate(timeout=timeout)
            return f"exited on its own (rc={proc.returncode})", pid
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            return f"did not exit within {timeout}s -- killed", pid
    except OSError as e:
        if getattr(e, "winerror", None) in (5, 225):
            return f"BLOCKED (WinError {e.winerror} -- EDR/AV prevention fired)", None
        return f"launch error: {e}", None
    except Exception as e:
        return f"error: {e}", None


def casing_variants(name):
    seen, out = set(), []
    for v in [name.lower(), name, name.upper()]:
        if v not in seen:
            seen.add(v)
            out.append(v)
    return out


def log_and_run(log, name, cfg, variant, cmd, cwd=None):
    shown = cmd if isinstance(cmd, str) else " ".join(cmd)
    print(f"    v{variant}: {shown}")
    ts = datetime.now().isoformat()
    status, pid = run_and_classify(cmd, cwd=cwd)
    print(f"         -> {status}  pid={pid}")
    log.append({"name": name, "spawn_style": cfg["spawn_style"], "variant": variant, "timestamp": ts,
                "command": shown, "status": status, "pid": pid, "mode": "live", "sigma": cfg.get("sigma", [])})
    time.sleep(CASE_PAUSE)
    return "BLOCKED" in status


def log_note(log, name, cfg, status, command="", mode="live"):
    log.append({"name": name, "spawn_style": cfg["spawn_style"], "variant": 0, "mode": mode,
                "timestamp": datetime.now().isoformat(), "command": command,
                "status": status, "pid": None, "sigma": cfg.get("sigma", [])})


def make_decoy(env, name, hashes):
    dest = env.work / name
    shutil.copy2(env.shell, dest)
    if sha256_of(dest) != hashes["shell"]:
        print(f"    [{name}] hash mismatch -- ABORTED")
        return None
    return dest


# ---------------------------------------------------------------- spawn styles
def run_decoy(env, name, cfg, log, hashes):
    names = casing_variants(cfg["decoy_name"]) if cfg.get("casing", True) else [cfg["decoy_name"]]
    for case_name in names:
        dest = make_decoy(env, case_name, hashes)
        if dest is None:
            continue
        for i, variant in enumerate(cfg["args_variants"], start=1):
            tail = variant(env)
            if tail is None:
                print(f"    v{i}: skipped (target already exists)")
                continue
            print(f"    [{case_name}]", end=" ")
            if log_and_run(log, name, cfg, i, f'"{dest}" {tail}'):
                return


def run_real(env, name, cfg, log, hashes):
    real = str(getattr(env, cfg["real_attr"]))
    for i, variant in enumerate(cfg["args_variants"], start=1):
        if log_and_run(log, name, cfg, i, [real] + variant(env)):
            return


def run_dll_load(env, name, cfg, log, hashes):
    folder = env.work / "Temporary ASP.NET Files" / "inert"
    dll, host = folder / "App_Web_bastest.dll", env.work / "ps" / "w3wp.exe"
    folder.mkdir(parents=True)
    host.parent.mkdir()
    # Two marker strings, no methods: loading it runs nothing
    source = ('public class App_Web_bastest { public static readonly string A = "winsxs"; '
              'public static readonly string B = "aspnet_webadmin"; }')
    quoted = str(dll).replace("'", "''")
    flags = ["-NoProfile", "-NonInteractive", "-Command"]
    subprocess.run([str(env.ps), *flags, f"Add-Type -TypeDefinition '{source}' "
                    f"-OutputAssembly '{quoted}' -OutputType Library"], capture_output=True, timeout=60)
    if not dll.exists():
        print("    SKIPPED - could not compile the inert DLL (PowerShell restricted or blocked)")
        log_note(log, name, cfg, "SKIPPED - could not compile the inert DLL")
        return
    shutil.copy2(env.ps, host)
    log_and_run(log, name, cfg, 1, [str(host), *flags, f"[Reflection.Assembly]::LoadFile('{quoted}') | Out-Null"])


def iis_up(port):
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("HEAD", "/")
        server = conn.getresponse().getheader("Server", "")
        conn.close()
        return "IIS" in server
    except (OSError, http.client.HTTPException):
        return False


def run_web(env, name, cfg, log, hashes):
    if not IIS_PORT or not iis_up(IIS_PORT):
        print(f"    SKIPPED - no local IIS answering on 127.0.0.1:{IIS_PORT}")
        log_note(log, name, cfg, "SKIPPED - no local IIS")
        return
    for path in cfg["paths"]:
        ts = datetime.now().isoformat()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", IIS_PORT, timeout=10)
            conn.request("GET", path, headers={"User-Agent": "INERT-DETECTION-TEST"})
            status = f"sent (HTTP {conn.getresponse().status})"
            conn.close()
        except (OSError, http.client.HTTPException) as exc:
            status = f"FAILED: {exc}"
        print(f"    GET {path} -> {status}")
        log.append({"name": name, "spawn_style": cfg["spawn_style"], "variant": path, "timestamp": ts,
                    "command": f"GET {path}", "status": status, "pid": None, "mode": "live", "sigma": cfg["sigma"]})
        time.sleep(CASE_PAUSE)


def exists(cmd):
    return subprocess.run(cmd, capture_output=True).returncode == 0


def run_task(env, name, cfg, log, hashes):
    if not TASK_TEST:
        print("    SKIPPED - TASK_TEST = False")
        log_note(log, name, cfg, "SKIPPED - TASK_TEST is off")
        return
    if exists(["schtasks", "/query", "/tn", cfg["name"]]):
        print(f"    !! task {cfg['name']} already exists -- NOT touched. Investigate: possible real compromise.")
        log_note(log, name, cfg, "SKIPPED - task already exists")
        return
    try:
        log_and_run(log, name, cfg, 1, f'schtasks /create /tn {cfg["name"]} /tr "cmd /c exit" /sc once /st 00:00')
        if not exists(["schtasks", "/query", "/tn", cfg["name"]]):
            print("    !! the task was NOT registered (policy or EDR refused it), so no 4698 event was produced")
            log[-1]["sigma"] = []
            log[-1]["status"] += " -- task NOT registered"
    finally:
        subprocess.run(["schtasks", "/delete", "/tn", cfg["name"], "/f"], capture_output=True)


def run_service(env, name, cfg, log, hashes):
    if exists(["sc", "query", cfg["name"]]):
        print(f"    !! service {cfg['name']} already exists -- NOT touched. Investigate it.")
        log_note(log, name, cfg, "SKIPPED - service already exists")
        return
    try:
        log_and_run(log, name, cfg, 1, f'sc create {cfg["name"]} binPath= "cmd /c exit" start= demand')
        if not exists(["sc", "query", cfg["name"]]):
            print("    note: the service was not created (Windows requires elevation for that).")
            print("          The sc.exe launch is still logged; the 7045 rule is covered by the replay evidence.")
            log[-1]["sigma"] = []
            log[-1]["status"] += " -- service NOT created (needs elevation); see replay evidence"
    finally:
        subprocess.run(["sc", "delete", cfg["name"]], capture_output=True)


def log_line(stem):
    # 192.0.2.x is a reserved documentation address
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    return f"{now} 192.0.2.10 GET {stem} - 80 - 192.0.2.20 INERT-DETECTION-TEST - 200\n"


def run_replay(env, name, cfg, log, hashes):
    if not WRITE_REPLAY:
        print("    SKIPPED - WRITE_REPLAY = False")
        log_note(log, name, cfg, "SKIPPED - WRITE_REPLAY is off", mode="replay")
        return
    out = env.replay_dir
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    (out / "u_ex_nemesiis_replay.log").write_bytes(
        (LOG_HEADER + "".join(log_line(stem) for stem in BAD_STEMS)).encode("utf-8"))
    with open(out / "replay_events.jsonl", "w", encoding="utf-8") as fh:
        for ev in REPLAY_EVENTS:
            fh.write(json.dumps({**ev, "TimeCreated": stamp, "Computer": os.environ.get("COMPUTERNAME")}) + "\n")
    (out / "README.txt").write_text(
        "Inert replay evidence written by nemesiis_purple_team_tester.py (nothing here was sent to a server).\n"
        "u_ex_nemesiis_replay.log  IIS W3C log lines with detection markers, for the web-server rules.\n"
        "replay_events.jsonl       one event record per line (System 7045, Defender 1116, Security 4663).\n"
        "Ingest them into your SIEM (or drop the log where your IIS log shipper reads) and check the alerts.\n"
        "Kept after the run on purpose; delete the folder when you are done.\n", encoding="utf-8")
    print(f"    wrote {out}")
    print("      u_ex_nemesiis_replay.log, replay_events.jsonl, README.txt -- ingest these into the SIEM")
    log_note(log, name, cfg, f"replay files written to {out}", command="write replay evidence", mode="replay")


STYLES = {"decoy": run_decoy, "real_binary": run_real, "dll_load": run_dll_load,
          "web_request": run_web, "system_task": run_task, "system_service": run_service, "replay": run_replay}


def sigma_lines(keys):
    return [f"{SIGMA[k][0]} ({SIGMA[k][1]})" for k in keys]


# ---------------------------------------------------------------- main
def main():
    if platform.system() != "Windows":
        print("Windows only -- exiting without doing anything.")
        sys.exit(1)

    env = Env(Path("."))
    for binary in (env.shell, env.recon):
        if not binary.exists():
            print(f"Cannot find {binary} -- aborting.")
            sys.exit(1)
    env.is_admin = is_admin()

    print("=" * 78)
    print("NemesIIS Purple-Team Tester -- LOLBAS-style, inert, no downloads")
    print("=" * 78)
    print("This WILL look like an intrusion to your EDR. It may alert your SOC or isolate the")
    print("machine. Use a test VM, get written approval, tell the SOC the time window.")
    print("Running as " + ("Administrator: the service test will run live." if env.is_admin else
          "a standard user: that is fine, nothing here needs elevation."))
    if "--yes" not in sys.argv and input("Type RUN to continue: ") != "RUN":
        sys.exit("Cancelled.")

    stray = sweep_stray_runs()
    if stray:
        print(f"Swept {len(stray)} leftover work folder(s) from a previous run.\n")

    work_dir = Path(tempfile.mkdtemp(prefix=f"nemlive_{RUN_STAMP}_"))
    env.work = work_dir
    hashes = {"shell": sha256_of(env.shell)}
    print(f"Canary tag     : {CANARY_TAG}")
    print(f"Work folder    : {work_dir}   <- search your SIEM for this name")
    print(f"cmd.exe SHA256 : {hashes['shell']}")
    print(f"Started        : {datetime.now().isoformat(timespec='seconds')}  host: {os.environ.get('COMPUTERNAME')}\n")

    if DROP_ARTIFACT_FILES:
        for fname, data in MARKER_FILES.items():
            (work_dir / fname).write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))

    log, started = [], datetime.now()
    try:
        for name, cfg in TEST_CASES.items():
            print("=" * 60)
            print(f"[*] {name}  [{cfg['spawn_style']}]")
            for line in sigma_lines(cfg["sigma"]):
                print(f"    Sigma  : {line}")
            print(f"    Test   : {cfg['scenario']}")
            print(f"    Cond   : {cfg['condition']}")
            print()
            try:
                ok, why = cfg.get("requires", lambda e: (True, ""))(env)
                if ok and cfg.get("prepare"):
                    ok, why = cfg["prepare"](env)
                if not ok:
                    print(f"    SKIPPED - {why}\n")
                    log_note(log, name, cfg, f"SKIPPED - {why}")
                    continue
                STYLES[cfg["spawn_style"]](env, name, cfg, log, hashes)
            except OSError as exc:
                blocked = getattr(exc, "winerror", None) in (5, 225)
                status = (f"BLOCKED (WinError {exc.winerror} -- EDR/AV prevention fired during setup)"
                          if blocked else f"setup error: {exc}")
                print(f"    {status}")
                log_note(log, name, cfg, status)
            print()
    finally:
        if HOLD_SECONDS and work_dir.exists():
            print(f"Holding {HOLD_SECONDS}s so file scanners can see the inert files. Ctrl+C = clean up now.")
            try:
                time.sleep(HOLD_SECONDS)
            except KeyboardInterrupt:
                print("Cleaning up now.")
        time.sleep(3)
        for p in env.made_files:
            try:
                p.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                print(f"  remove manually: {p} ({exc})")
        for d in env.made_dirs:
            shutil.rmtree(d, ignore_errors=True)
        cleaned, leftover = verified_cleanup(work_dir)
        leftover += [str(p) for p in env.made_files + env.made_dirs if p.exists()]

    print("=" * 78)
    print(f"CLEANUP: {work_dir} removed = {cleaned}")
    for f in leftover:
        print(f"  LEFT BEHIND (remove manually): {f}")
    if cleaned and not leftover:
        print("  all test files, folders, the task and the service are gone")
    print("=" * 78 + "\n")

    ran = [e for e in log if not e["status"].startswith("SKIPPED")]
    live = {k for e in ran if e.get("mode") == "live" for k in e["sigma"]}
    replay = {k for e in ran if e.get("mode") == "replay" for k in e["sigma"]}
    replay_only = [k for k in SIGMA if k in replay and k not in live]
    uncovered = [k for k in SIGMA if k not in live and k not in replay]

    if KEEP_RESULTS_LOG:
        results_file = Path.cwd() / f"nemesiis_purple_results_{RUN_STAMP}.json"
        with open(results_file, "w", encoding="utf-8") as f:
            json.dump({"canary_tag": CANARY_TAG, "work_dir": str(work_dir), "host": os.environ.get("COMPUTERNAME"),
                       "administrator": env.is_admin, "started": started.isoformat(),
                       "ended": datetime.now().isoformat(), "cmd_sha256": hashes["shell"],
                       "work_dir_cleaned": cleaned and not leftover,
                       "sigma_live": sorted(SIGMA[k][1] for k in live),
                       "sigma_replay_only": sorted(SIGMA[k][1] for k in replay_only),
                       "results": log}, f, indent=2)
        print(f"Results saved: {results_file}")

    blocked = sum(1 for e in log if "BLOCKED" in e["status"])
    print(f"\nSearch your SIEM/Sigma backend for: {work_dir.name}  (and the canary {CANARY_TAG})")
    print(f"Test window    : {started:%H:%M:%S} to {datetime.now():%H:%M:%S}")
    print(f"EDR blocked    : {blocked} event(s)")
    print(f"Events         : {len([e for e in ran if e.get('mode') == 'live'])} launched, "
          f"{len([e for e in log if e['status'].startswith('SKIPPED')])} skipped")
    print(f"Sigma coverage : {len(live)} live + {len(replay_only)} via replay evidence = "
          f"{len(live) + len(replay_only)}/{len(SIGMA)} rules")
    if replay_only:
        print(f"  replay evidence to ingest ({env.replay_dir}):")
        for k in replay_only:
            print(f"    {SIGMA[k][0]}")
    for k in uncovered:
        print(f"  NOT covered in this run: {SIGMA[k][0]}")


if __name__ == "__main__":
    main()
