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
        self.hostname = self.sys32 / "hostname.exe"
        self.ps = self.sys32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        net = self.windir / "Microsoft.NET" / "Framework64" / "v4.0.30319"
        self.vbc, self.msbuild = net / "vbc.exe", net / "MSBuild.exe"
        self.wintemp = self.windir / "Temp"
        self.token = "".join(random.choices(string.ascii_lowercase + string.digits, k=6))
        self.out = self.wintemp / f"o_{self.token}.txt"
        self.tool = self.wintemp / "gp.exe"
        self.programdata = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
        self.tool_ok = set()
        self.staging = self.programdata / (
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


def prep_staging(env):
    env.staging.mkdir()
    env.made_dirs.append(env.staging)
    return True, ""


def prep_webadmin(env):
    page = env.webadmin_page()
    return (page is not None, "no WinSxS aspnet_webadmin page on this host")


def prep_readback(env):
    return (env.fresh(env.out), f"{env.out} already exists")


# Names the rules watch. The files are copies of whoami.exe under those names (nothing else).
TEMP_TOOLS = ["cs_sync.exe", "zcs.exe", "gp.exe", "svchost.exe", "nm-helper.exe"]
NAME_ONLY_TOOLS = ["GodPotato-NET4.exe", "PrintSpoofer.exe", "PrintSpoofer64.exe"]


def prep_tools(env):
    for n in TEMP_TOOLS:
        path = env.wintemp / n
        if env.fresh(path):
            shutil.copy2(env.recon, path)
            env.tool_ok.add(path)
    netsvc = env.programdata / "netsvc"
    if netsvc.exists():
        print(f"    !! {netsvc} already exists -- NOT touched. Investigate it (possible real compromise).")
    else:
        netsvc.mkdir()
        env.made_dirs.append(netsvc)
        shutil.copy2(env.recon, netsvc / "netsvc.exe")
        env.tool_ok.add(netsvc / "netsvc.exe")
    kids = env.work / "children"
    kids.mkdir(exist_ok=True)
    for n in NAME_ONLY_TOOLS + ["svchost.exe"]:
        shutil.copy2(env.recon, kids / n)
    return True, ""


def q(path, extra=""):
    """cmd tail that runs one quoted path: /d /c ""path" extra" (cmd strips the outer quotes)."""
    return f'/d /c ""{path}"{(" " + extra) if extra else ""}"'


def run_tool(path_of):
    return lambda env: q(path_of(env)) if path_of(env) in env.tool_ok else None


def temp_drop(name, text="INERT"):
    def variant(env):
        target = env.wintemp / name
        return f'/d /c "echo {text}> {target}"' if env.fresh(target) else None
    return variant


# Every Image the rule "IIS Worker Process Starts a Shell or Discovery Tool" lists. "real" runs the
# genuine read-only Windows tool; "decoy" runs a copy of hostname.exe under that name, so a tool that
# could pop a dialog or do real work (mshta, wscript, certutil ...) never does, as in the LOLBAS tester.
W3WP_CHILDREN = [
    ("cmd.exe", "real", "/d /c hostname"),
    ("powershell.exe", "decoy", "-NoProfile -Command hostname"),
    ("pwsh.exe", "decoy", "-NoProfile -Command hostname"),
    ("wscript.exe", "decoy", "//B //Nologo"),
    ("cscript.exe", "decoy", "//Nologo"),
    ("mshta.exe", "decoy", ""),
    ("certutil.exe", "decoy", "-?"),
    ("whoami.exe", "real", ""),
    ("hostname.exe", "real", ""),
    ("ipconfig.exe", "real", ""),
    ("tasklist.exe", "real", ""),
    ("netstat.exe", "real", "-ano"),
    ("net.exe", "real", "help"),
    ("net1.exe", "real", "help"),
    ("route.exe", "real", "print"),
    ("nltest.exe", "real", "/?"),
    ("systeminfo.exe", "real", ""),
    ("quser.exe", "real", ""),
    ("query.exe", "real", "user"),
]
MACHINEKEY_TERMS = ["machineKey", "validationKey", "decryptionKey", "AutoGenKey", "connectionString",
                    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AZURE_CLIENT_SECRET"]
STAGING_TEMP_NAMES = ["cs.out", "cs.err", "deliver.out", "srv.bin", "px.txt", "recon2.bat",
                      "zcj_sam.hiv", "zcj_sys.hiv", "zc_inert.txt", "KB123456.tmp", "nemesis_url-main_1.txt"]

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
    "W3wp-Child-Processes": {
        "spawn_style": "w3wp_children",
        "sigma": ["wt_shell", "sa_shell"],
        "scenario": "w3wp.exe (a cmd.exe copy) is the PARENT of each of the 19 listed child images: cmd, powershell, pwsh, "
                    "wscript, cscript, mshta, certutil, whoami, hostname, ipconfig, tasklist, netstat, net, net1, route, "
                    "nltest, systeminfo, quser, query",
        "condition": "ParentImage|endswith '\\w3wp.exe' + Image|endswith one of the 19 listed names (decoys for the risky ones)",
    },
    "W3wp-Execution-Canary": {
        "spawn_style": "decoy", "decoy_name": "w3wp.exe",
        "sigma": ["sa_canary"],
        "scenario": "post-exploitation canary commands run from the IIS worker",
        "condition": "CommandLine contains 'echo NEMESIIS-RCE:' or 'echo artex-7421', or an arithmetic canary such as 'set /a 12345678-1'",
        "args_variants": [
            lambda env: '/d /c "cmd /d /c echo NEMESIIS-RCE:SAFETEST"',
            lambda env: '/d /c "cmd /d /c echo artex-7421"',
            lambda env: '/d /c "cmd /d /c set /a 12345678-1"',
        ],
    },
    "W3wp-MachineKey-Search": {
        "spawn_style": "decoy", "decoy_name": "w3wp.exe",
        "sigma": ["sa_mkey"],
        "scenario": "IIS worker searches an inert text file for each secret term the rule lists",
        "condition": "ParentImage|endswith '\\w3wp.exe' + CommandLine contains " + ", ".join(MACHINEKEY_TERMS),
        "prepare": prep_inert_txt,
        "args_variants": [
            (lambda t: (lambda env: f'/d /c findstr {t} "{env.work / "inert.txt"}"'))(term)
            for term in MACHINEKEY_TERMS
        ],
    },
    "W3wp-Output-ReadBack": {
        "spawn_style": "decoy", "decoy_name": "w3wp.exe", "casing": False,
        "sigma": ["sa_readback", "sa_staging"],
        "scenario": "run-and-read-back loader writes command output to Windows Temp (o_<token>.txt)",
        "condition": "CommandLine matches '> C:\\Windows\\TEMP\\o_<6 chars>.txt' ('echo SAFETEST>' redirect)",
        "prepare": prep_readback,
        "args_variants": [
            lambda env: f'/d /c "echo SAFETEST> {env.out}"',
        ],
    },
    "W3wp-Script-Drop": {
        "spawn_style": "decoy", "decoy_name": "w3wp.exe", "casing": False,
        "sigma": ["sa_script"],
        "scenario": "IIS worker writes .aspx, .ashx and .asmx files; written to the work folder, not served",
        "condition": "file_event: Image|endswith '\\w3wp.exe' + TargetFilename ends with .aspx / .ashx / .asmx (not under Temporary ASP.NET Files)",
        "args_variants": [
            (lambda ext: (lambda env: f'/d /c "echo INERT> {env.work / ("inert" + ext)}"'))(e)
            for e in (".aspx", ".ashx", ".asmx")
        ],
    },
    "Keyed-WebShell-Name": {
        "spawn_style": "decoy", "decoy_name": "w3wp.exe", "casing": False,
        "sigma": ["sa_script"],
        "scenario": "inert file named like a keyed web shell (aspnet_client\\_vti_*.aspx)",
        "condition": "file_event: TargetFilename matches \\_vti_<6 hex>.aspx",
        "prepare": prep_aspnet_client,
        "args_variants": [
            lambda env: f'/d /c "echo INERT> {env.work / "aspnet_client" / "_vti_0a1b2c.aspx"}"',
        ],
    },
    "Srv-Exe-Script-Drop": {
        "spawn_style": "decoy", "decoy_name": "srv.exe", "casing": False,
        "sigma": ["sa_script"],
        "scenario": "inert sh.aspx written by a cmd.exe copy named srv.exe",
        "condition": "file_event: TargetFilename|endswith '\\sh.aspx' + Image|endswith '\\srv.exe'",
        "args_variants": [
            lambda env: f'/d /c "echo INERT> {env.work / "sh.aspx"}"',
        ],
    },
    "Reported-Tool-Paths": {
        "spawn_style": "decoy", "decoy_name": "w3wp.exe", "casing": False,
        "sigma": ["sa_tools", "wt_shell", "sa_shell"],
        "scenario": "whoami.exe copies named like the reported tools run from w3wp: Windows\\Temp\\{cs_sync,zcs,gp,svchost,nm-helper}.exe, "
                    "ProgramData\\netsvc\\netsvc.exe, GodPotato-NET4 / PrintSpoofer(64).exe names, and 'svchost.exe --bypass'",
        "condition": "Image under C:\\Windows\\Temp\\ with a reported name, or ...\\ProgramData\\netsvc\\netsvc.exe, or a reported tool name, or CommandLine contains 'svchost.exe --bypass'",
        "prepare": prep_tools,
        "args_variants": (
            [run_tool((lambda n: (lambda env: env.wintemp / n))(n)) for n in TEMP_TOOLS]
            + [run_tool(lambda env: env.programdata / "netsvc" / "netsvc.exe")]
            + [(lambda n: (lambda env: q(env.work / "children" / n)))(n) for n in NAME_ONLY_TOOLS]
            + [lambda env: ("/d /c svchost.exe --bypass", str(env.work / "children"))]
        ),
    },
    "Reported-Staging-Files": {
        "spawn_style": "decoy", "decoy_name": "w3wp.exe", "casing": False,
        "sigma": ["sa_staging"],
        "scenario": "inert files under every reported staging name in Windows\\Temp (cs.out, cs.err, deliver.out, srv.bin, px.txt, "
                    "recon2.bat, zcj_*.hiv, zc*.txt, KB*.tmp, nemesis_url-main_*.txt) and ProgramData\\DeviceHealth_*\\{task.xml,project.xml,payload.dat}",
        "condition": "file_event: TargetFilename matches the reported staging names or patterns (cs_sync.exe and zcs.exe come from the tool-path test)",
        "prepare": prep_staging,
        "args_variants": (
            [temp_drop(n, "REM INERT" if n.endswith(".bat") else "INERT") for n in STAGING_TEMP_NAMES]
            + [(lambda n: (lambda env: f'/d /c "echo INERT> {env.staging / n}"'))(n)
               for n in ("task.xml", "project.xml", "payload.dat")]
        ),
    },
    "MSBuild-Version": {
        "spawn_style": "real_binary", "real_attr": "msbuild",
        "sigma": ["sa_msbuild"],
        "scenario": "MSBuild.exe naming the staging project path (/version prints the version and builds nothing)",
        "condition": "Image|endswith '\\MSBuild.exe' + CommandLine contains '\\ProgramData\\DeviceHealth_'",
        "requires": need("msbuild", "MSBuild.exe"),
        "args_variants": [
            lambda env: ["/nologo", "/version", str(env.staging / "project.xml")],
        ],
    },
    "WinSxS-WebAdmin-Read": {
        "spawn_style": "decoy", "decoy_name": "w3wp.exe", "casing": False,
        "sigma": ["sa_winsxs"],
        "scenario": "IIS worker reads the aspnet_webadmin default.aspx in WinSxS (read only; needs an audit SACL)",
        "condition": "Security 4663: ProcessName ends with w3wp.exe + ObjectName in WinSxS\\*aspnet_webadmin*\\default.aspx + AccessList %%4416",
        "prepare": prep_webadmin,
        "args_variants": [
            lambda env: f'/d /c "type "{env.webadmin_page()}" >nul"',
        ],
    },
    "Wwwroot-Audit-Live": {
        "spawn_style": "audit_live",
        "sigma": [],
        "scenario": "elevated only: audit SACL on a private ...\\inetpub\\wwwroot\\ folder, then w3wp writes (0x2), appends (0x4) and reads (0x1) .aspx/.ashx/.asmx",
        "condition": "Security 4663: ProcessName ends with w3wp.exe, ObjectName contains \\inetpub\\wwwroot\\ and ends .aspx, AccessMask 0x2 / 0x4 / 0x1 (needs Audit File System)",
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
        "scenario": "task 'SysSh2' created for the current user, never run, then deleted; plus a query that names a DeviceHealth task path",
        "condition": "Security 4698 TaskName '\\SysSh2'; schtasks.exe with SysSh2 or '\\Microsoft\\Windows\\DeviceHealth\\D<10 hex>' in the command line",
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
        "scenario": "writes an IIS-format log (encoded and decoded request shapes, blocked and not blocked) and event records "
                    "(4663 with wwwroot .aspx masks, Defender, 7045) for what cannot be produced live",
        "condition": "ingest nemesiis_replay\\u_ex_nemesiis_replay.log and replay_events.jsonl into the SIEM, then check the alerts",
    },
}

# ---------------------------------------------------------------- replay evidence (inert, nothing is sent anywhere)
LOG_HEADER = (
    "#Software: Microsoft Internet Information Services 10.0\n"
    "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username "
    "c-ip cs(User-Agent) cs(Referer) sc-status\n"
)
W3WP_PATH = r"C:\Windows\System32\inetsrv\w3wp.exe"
# AccessMask -> AccessList as Windows writes it in event 4663
ACCESS_MASKS = {"0x1": "%%4416", "0x2": "%%4417", "0x4": "%%4418", "0x6": "%%4417 %%4418",
                "0x10000": "%%1537", "0x120089": "%%1538 %%1541 %%4416 %%4419 %%4423"}
GOOD_STEMS = ["/", "/index.aspx", "/images/logo.png", "/api/orders", "/help/.well-known/x"]


def replay_events():
    """(attack-shaped events, benign control events); every value is inert text."""
    def e4663(proc, obj, mask):
        return {"channel": "Security", "EventID": "4663", "SubjectUserName": "IIS APPPOOL\\DefaultAppPool",
                "ObjectType": "File", "ProcessName": proc, "ObjectName": obj,
                "AccessMask": mask, "AccessList": ACCESS_MASKS[mask]}
    bad = []
    for ext in (".aspx", ".ashx", ".asmx"):          # w3wp touching a script file in the web root
        for mask in ("0x2", "0x4", "0x6", "0x1", "0x120089"):
            bad.append(e4663(W3WP_PATH, r"C:\inetpub\wwwroot\inert" + ext, mask))
    bad.append(e4663(W3WP_PATH, r"C:\inetpub\wwwroot\app\inert.aspx", "0x10000"))
    bad.append(e4663(W3WP_PATH, r"C:\Windows\WinSxS\inert\aspnet_webadmin\default.aspx", "0x1"))
    bad += [{"channel": "System", "EventID": "7045", "Provider_Name": "Service Control Manager", "ServiceName": n}
            for n in ("zc00000000000000", "zc12345678901234")]
    bad += [{"channel": "Microsoft-Windows-Windows Defender/Operational", "EventID": eid,
             "ThreatName": f"Exploit:Script/{n}.INERT"}
            for eid in ("1116", "1117") for n in ("IISNemes", "IISMemLeak", "IISLeak", "IISAuthBypass")]
    bad.append({"channel": "Security", "EventID": "4698", "TaskName": "\\SysSh2"})
    good = [e4663(r"C:\Windows\explorer.exe", r"C:\inetpub\wwwroot\inert.aspx", "0x1"),
            e4663(W3WP_PATH, r"C:\inetpub\logs\LogFiles\W3SVC1\u_ex_benign.log", "0x4"),
            e4663(W3WP_PATH, r"C:\inetpub\wwwroot\logo.png", "0x1"),
            {"channel": "System", "EventID": "7045", "Provider_Name": "Service Control Manager", "ServiceName": "Spooler"},
            {"channel": "Microsoft-Windows-Windows Defender/Operational", "EventID": "1116",
             "ThreatName": "Virus:DOS/EICAR_Test_File"},
            {"channel": "Security", "EventID": "4698", "TaskName": "\\Backup"}]
    return bad, good


# Request shapes for the web rules. Written to a LOG FILE only; nothing here is ever sent to a server.
QUOTES = [("raw U+201D", "\u201d"), ("raw U+201C", "\u201c"), ("%E2%80%9D", "%E2%80%9D"), ("%E2%80%9C", "%E2%80%9C"),
          ("%e2%80%9d", "%e2%80%9d"), ("%e2%80%9c", "%e2%80%9c"), ("double-encoded %25E2%2580%259D", "%25E2%2580%259D"),
          ("full-width %EF%BC%82", "%EF%BC%82"), ("ascii %22", "%22")]
SEPS = [("raw U+2028", "\u2028"), ("raw U+2029", "\u2029"), ("%E2%80%A8", "%E2%80%A8"), ("%E2%80%A9", "%E2%80%A9"),
        ("%e2%80%a8", "%e2%80%a8"), ("%e2%80%a9", "%e2%80%a9"), ("double-encoded %25E2%2580%25A8", "%25E2%2580%25A8"),
        ("double-encoded %25E2%2580%25A9", "%25E2%2580%25A9"), ("raw U+2028", "\u2028")]
NOT_BLOCKED, BLOCKED = (200, 404, 500), (403, 400)     # status codes: reached the app vs stopped at the edge


def web_rows():
    """(family, variant, status, request path as it would appear in cs-uri-stem)."""
    rows = []
    def add(family, variant, stem, statuses):
        rows.extend((family, variant, st, stem) for st in statuses)
    for i, (qname, quote) in enumerate(QUOTES):
        sname, sep = SEPS[i]
        add("breakout + separator + traversal", f"{qname} with {sname}",
            f"/:{quote},1){sep}Shared+Sub+New+INERT_TEST_HttpContext.Current.Response/.../INERT",
            NOT_BLOCKED + BLOCKED)
    add("injected code", "plus-separated", "/INERT/Shared+Sub+New+INERT_TEST_HttpContext.Current.Response", NOT_BLOCKED)
    add("injected code", "%20-separated", "/INERT/Shared%20Sub%20New%20INERT_TEST_HttpContext.Current.Response", NOT_BLOCKED)
    add("wrapper marker", "raw #", "/INERT/Sub+R(__ctrl)+#Const+P=1+#EndIf", NOT_BLOCKED)
    add("wrapper marker", "encoded %23", "/INERT/Sub+R(__ctrl)+%23Const+P=1+%23EndIf", NOT_BLOCKED)
    for name, stem in (("../ after (X(", "/(X(INERT_TEST))/../INERT"), ("%2e%2e lower", "/(S(INERT))/%2e%2e/INERT"),
                       ("%2E%2E upper", "/(S(INERT))/%2E%2E/INERT"), ("backslash", "/(X(INERT))\\..\\INERT")):
        add("CVE-2026-105519 cookieless traversal", name, stem, NOT_BLOCKED + (403,))
    add("WinSxS dot segments", "plain", "/" + "/".join(["..."] * 7) + "/Windows/WinSxS/INERT_TEST/aspnet_webadmin/INERT.txt", NOT_BLOCKED)
    add("WinSxS dot segments", "%2E-encoded", "/" + "/".join(["%2E%2E%2E"] * 7) + "/Windows/WinSxS/INERT_TEST/aspnet_webadmin/INERT.txt", NOT_BLOCKED)
    for stem in ("/cache_y3rso1.aspx", "/aspnet_client/_vti_0a1b2c.aspx", "/system_web/x/_vti_a1b2c3.aspx",
                 "/app_start/_vti_0a0b0c.aspx", "/config/_vti_00ff00.aspx"):
        add("reported loader route / keyed web shell", stem, stem, NOT_BLOCKED + (403,))
    add("IIS2Bleed short-name", "8.3 probe", "/WEB~1.CON", NOT_BLOCKED)
    return rows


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
    print(f"    {'v' + str(variant) if isinstance(variant, int) else variant}: {shown}")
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
            cwd = None
            if isinstance(tail, tuple):
                tail, cwd = tail
            if tail is None:
                print(f"    v{i}: skipped (target already exists)")
                continue
            print(f"    [{case_name}]", end=" ")
            if log_and_run(log, name, cfg, i, f'"{dest}" {tail}', cwd=cwd):
                return


def run_children(env, name, cfg, log, hashes):
    """w3wp.exe (a cmd.exe copy) as the parent of every child image the rule lists."""
    kids = env.work / "children"
    kids.mkdir(exist_ok=True)
    source = env.hostname if env.hostname.exists() else env.recon
    source_hash = sha256_of(source)
    for parent_name in casing_variants("w3wp.exe"):
        parent = make_decoy(env, parent_name, hashes)
        if parent is None:
            continue
        for image, mode, args in W3WP_CHILDREN:
            real = env.sys32 / image
            if mode == "real" and real.exists():
                path, label = real, f"{image} (real)"
            else:
                path, label = kids / image, f"{image} (decoy: hostname.exe copy)"
                if not path.exists():
                    shutil.copy2(source, path)
                if sha256_of(path) != source_hash:
                    print(f"    [{image}] hash mismatch -- skipped")
                    continue
            print(f"    [{parent_name} -> {label}]", end=" ")
            log_and_run(log, name, cfg, image, f'"{parent}" ' + q(path, args))


def audit_file_system_on():
    res = subprocess.run(["auditpol", "/get", "/subcategory:File System"], capture_output=True,
                         encoding="utf-8", errors="replace")
    return "Success" in res.stdout


def run_audit_live(env, name, cfg, log, hashes):
    if not env.is_admin:
        print("    SKIPPED - setting an audit SACL needs Administrator. The replay evidence carries the 4663 events instead.")
        log_note(log, name, cfg, "SKIPPED - needs Administrator (audit SACL); see replay evidence")
        return
    if not audit_file_system_on():
        print("    note: 'Audit File System' (Success) is OFF on this host, so no 4663 will be written even though")
        print("          the steps below run. Turn it on yourself if you want live 4663 events (this script never changes policy).")
    root = env.work / "inetpub" / "wwwroot"
    root.mkdir(parents=True)
    # audit rule on OUR private folder only; it disappears with the folder
    ps = (f"$p='{str(root).replace(chr(39), chr(39) * 2)}'; $acl=Get-Acl -LiteralPath $p -Audit; "
          "$r=New-Object System.Security.AccessControl.FileSystemAuditRule('Everyone','ReadData,WriteData,AppendData',"
          "'ContainerInherit,ObjectInherit','None','Success'); $acl.AddAuditRule($r); Set-Acl -LiteralPath $p -AclObject $acl")
    res = subprocess.run([str(env.ps), "-NoProfile", "-NonInteractive", "-Command", ps], capture_output=True, timeout=60)
    if res.returncode != 0:
        print("    SKIPPED - could not set the audit rule (PowerShell restricted or blocked)")
        log_note(log, name, cfg, "SKIPPED - audit rule could not be set")
        return
    parent = make_decoy(env, "w3wp.exe", hashes)
    if parent is None:
        return
    page = root / "inert.aspx"
    steps = [("write 0x2", f'/d /c "echo INERT> {page}"'), ("append 0x4", f'/d /c "echo INERT>> {page}"'),
             ("read 0x1", f'/d /c "type "{page}" >nul"'),
             ("write .ashx", f'/d /c "echo INERT> {root / "inert.ashx"}"'),
             ("write .asmx", f'/d /c "echo INERT> {root / "inert.asmx"}"')]
    for label, tail in steps:
        print(f"    [{label}]", end=" ")
        log_and_run(log, name, cfg, label, f'"{parent}" {tail}')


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
        hexid = "".join(random.choices("0123456789abcdef", k=10))   # query only: nothing is created
        log_and_run(log, name, cfg, 2, f"schtasks /query /tn \\Microsoft\\Windows\\DeviceHealth\\D{hexid}")
        log[-1]["sigma"] = ["sa_msbuild"]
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


SIGMA_4663_RULE = """title: IIS Worker Writes Or Appends A Script File In The Web Root (4663)
id: 5b0d6c1e-3f0a-4c7e-9a52-7d2c8e41b6a3
status: experimental
description: >
    The IIS worker process wrote or appended to an .aspx, .ashx or .asmx file under inetpub\\wwwroot.
    Normal publishing is done by deployment tools, not by w3wp.exe, so this is a web shell indicator.
logsource:
    product: windows
    service: security
    definition: 'Requirements: Audit File System (success) and a write/append SACL on the web root'
detection:
    selection:
        EventID: 4663
        ProcessName|endswith: '\\w3wp.exe'
        ObjectName|contains: '\\inetpub\\wwwroot\\'
        ObjectName|endswith:
            - '.aspx'
            - '.ashx'
            - '.asmx'
        AccessMask:
            - '0x2'
            - '0x4'
            - '0x6'
    condition: selection
falsepositives:
    - Applications that deliberately write generated pages from the worker process
level: high
"""


def log_line(stem, status=200):
    # 192.0.2.x is a reserved documentation address
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    return f"{now} 192.0.2.10 GET {stem} - 80 - 192.0.2.20 INERT-DETECTION-TEST - {status}\n"


def run_replay(env, name, cfg, log, hashes):
    if not WRITE_REPLAY:
        print("    SKIPPED - WRITE_REPLAY = False")
        log_note(log, name, cfg, "SKIPPED - WRITE_REPLAY is off", mode="replay")
        return
    out = env.replay_dir
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    host = os.environ.get("COMPUTERNAME")
    rows = web_rows()
    (out / "u_ex_nemesiis_replay.log").write_bytes(
        (LOG_HEADER + "".join(log_line(stem, st) for _, _, st, stem in rows)).encode("utf-8"))
    (out / "u_ex_benign_replay.log").write_bytes(
        (LOG_HEADER + "".join(log_line(stem) for stem in GOOD_STEMS)
         + log_line("/help/%E2%80%9Cquoted%E2%80%9D-page") + log_line("/docs/a/../b")).encode("utf-8"))
    manifest = [{"line": n, "family": fam, "variant": var, "status": st, "blocked": st in BLOCKED, "path": stem}
                for n, (fam, var, st, stem) in enumerate(rows, start=1)]
    (out / "replay_manifest.json").write_text(json.dumps(manifest, indent=1, ensure_ascii=True), encoding="utf-8")
    bad, good = replay_events()
    for fname, events in (("replay_events.jsonl", bad), ("replay_benign_events.jsonl", good)):
        with open(out / fname, "w", encoding="utf-8") as fh:
            for ev in events:
                fh.write(json.dumps({**ev, "TimeCreated": stamp, "Computer": host}) + "\n")
    (out / "sigma_w3wp_webroot_script_write_4663.yml").write_text(SIGMA_4663_RULE, encoding="utf-8")
    (out / "README.txt").write_text(
        "Inert replay evidence written by nemesiis_purple_team_tester.py (nothing here was sent to a server).\n"
        "u_ex_nemesiis_replay.log   IIS W3C lines: request shapes in raw and percent-encoded forms, each with\n"
        "                           not-blocked (200/404/500) and blocked (403/400) status codes.\n"
        "replay_manifest.json       one row per log line: family, variant, status, blocked yes/no.\n"
        "replay_events.jsonl        event records: Security 4663 (w3wp.exe, inetpub\\wwwroot, .aspx/.ashx/.asmx,\n"
        "                           AccessMask 0x2/0x4/0x6/0x1/0x120089/0x10000), System 7045, Defender 1116/1117, 4698.\n"
        "sigma_w3wp_webroot_script_write_4663.yml  a draft rule for those 4663 events (none of the four public rule\n"
        "                           sets covers them). Written by this script, not reviewed by anyone else: tune it first.\n"
        "u_ex_benign_replay.log / replay_benign_events.jsonl  controls that must NOT alert.\n"
        "Ingest them into your SIEM (or drop the log where your IIS log shipper reads) and check the alerts.\n"
        "Kept after the run on purpose; delete the folder when you are done.\n", encoding="utf-8")
    print(f"    wrote {out}: {len(rows)} request lines ({sum(1 for r in rows if r[2] in BLOCKED)} blocked, "
          f"{sum(1 for r in rows if r[2] not in BLOCKED)} not blocked), {len(bad)} events, plus benign controls")
    log_note(log, name, cfg, f"replay files written to {out}", command="write replay evidence", mode="replay")


STYLES = {"decoy": run_decoy, "real_binary": run_real, "dll_load": run_dll_load,
          "web_request": run_web, "system_task": run_task, "system_service": run_service, "replay": run_replay,
          "w3wp_children": run_children, "audit_live": run_audit_live}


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
