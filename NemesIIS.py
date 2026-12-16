#!/usr/bin/env python3
"""
Detection test for NemesIIS (CVE-2026-142748, ASP.NET) and the related IIS flaws
CVE-2026-105519 and CVE-2026-145705 (IIS2Bleed) - inert, for authorised testing only.

No exploit and no payload.

Just run it:
  python nemesiis_detection_test.py

It installs its two Python libraries if missing, gets the latest public rules, runs
the offline rule test, then (Windows only, after you type RUN) the live test:
harmless commands from a look-alike w3wp.exe, an empty DLL, inert files, and, when
run as Administrator, a never-started task and service. Everything is removed again.
To change what it does, edit SETTINGS below. Needs Python 3.8+ and git.
"""
import csv, http.client, os, random, re, shutil, string, subprocess, sys, tempfile, time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

# ---------------------------------------------------------------- SETTINGS
RUN_LIVE_TEST = True      # False = offline rule test only
HOLD_SECONDS = 300        # keep test files for scans (Ctrl+C skips the wait)
IIS_PORT = 80             # local IIS for two marker requests; None = never send
SYSTEM_CHANGES = True     # task and service test (only when run as Administrator)

try:
    import yaml
    import yara
except ImportError:
    print("Installing yara-python and pyyaml...")
    if subprocess.run([sys.executable, "-m", "pip", "install", "yara-python", "pyyaml"]).returncode:
        sys.exit("Install failed. Run: pip install yara-python pyyaml")
    import yaml
    import yara

HERE = Path(__file__).resolve().parent

REPOS = {
    "watchtowr": "https://github.com/watchtowrlabs/nemesiis-cve-2026-142748-iocs",
    "saiedatef": "https://github.com/saiedatef/CVE-2026-142748-NemesIIS-Detections",
    "benyoungnz": "https://github.com/benyoungnz/nemesiis-iis2bleed-detection",
    "nextron": "https://github.com/Neo23x0/signature-base",
}
YARA_FILES = {
    "watchtowr": "detection-rules/yara/nemesiis_cve_2026_142748.yar",
    "saiedatef": "yara/nemesiis.yar",
    "benyoungnz": "rules/nemesiis_iis2bleed.yar",
    "nextron": "yara/expl_nemesiis_cve_2026_142748.yar",
}
SIGMA_DIRS = {"watchtowr": "detection-rules/sigma", "saiedatef": "sigma"}

# ---------------------------------------------------------------- inert fixtures
Q, LS = "\u201d", "\u2028"   # curly quote and line separator that the rules look for

LOG_HEADER = (
    "#Software: Microsoft Internet Information Services 10.0\n"
    "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username "
    "c-ip cs(User-Agent) cs(Referer) sc-status\n"
)

def log_line(stem):
    # 192.0.2.x is a reserved documentation address
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    return (f"{now} 192.0.2.10 GET {stem} - 80 - 192.0.2.20 "
            "INERT-DETECTION-TEST - 200\n")

# Detection markers only: no working path, token or code.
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
GOOD_STEMS = ["/", "/index.aspx", "/images/logo.png", "/api/orders", "/help/.well-known/x"]

FILES = {
    "u_ex_test.log": LOG_HEADER + "".join(map(log_line, BAD_STEMS)),
    "build_record.txt": (
        '<preserve resultType="INERT_TEST" virtualPath="/INERT/WinSxS/INERT/'
        f'aspnet_webadmin/{Q},1){LS}INERT">\n'),
    "generated_source.txt": (
        f'#ExternalSource("INERT_TEST/aspnet_webadmin/{Q},1){LS}\n'
        "INERT markers, not code: Sub R(__ctrl) | #Const P=1 | #EndIf\n"),
    "captured_request.txt": "INERT TEST ,1)%E2%80%A8 %E2%80%9D %E2%80%A8 End%20INERT\n",
    # Keyword-only text files for the generic post-exploitation rules; none can run.
    "keywords_shell.txt": "INERT TEXT <%@ Page | Process.Start | Request.Form\n",
    "keywords_loader.txt": (
        "INERT TEXT <%@ Page | RijndaelManaged | CipherMode.ECB | Assembly.Load | CreateInstance\n"),
    "keywords_headers.txt": 'INERT TEXT <%@ | System.Web | "X-K" "X-Op" "X-Exe"\n',
    "webconfig_posture.txt": '<configuration><machineKey validationKey="' + "0" * 64 + '"/>\n',
    # Fake headers only: not a real event log or memory dump
    "fake_evtx.bin": b"ElfFile\0" + "Cannot use a leading .. to exit above the top directory"
                     .encode("utf-16-le"),
    "fake_dump.bin": b"PAGEDU64" + bytes(48) + (0x3B).to_bytes(4, "little"),
}
BENIGN_FILES = {
    "u_ex_benign.log": LOG_HEADER + "".join(map(log_line, GOOD_STEMS)),
    "benign.txt": "Ordinary release notes. Nothing to detect here.\n",
}

FAKE = r"C:\Temp\nemlive\w3wp.exe"
CMD = r"C:\Windows\System32\cmd.exe"
VBC = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\vbc.exe"

def proc(image, cmdline, parent=FAKE):
    return {"Image": image, "CommandLine": cmdline, "ParentImage": parent}

WINTEMP = r"C:\Windows\Temp"
PROC_EVENTS = [   # vbc first: the correlation rule wants compile, then shell
    proc(VBC, VBC + ' /? "Temporary ASP.NET Files"'),
    proc(r"C:\Windows\System32\whoami.exe", "whoami"),
    proc(CMD, "cmd /d /c echo NEMESIIS-RCE:SAFETEST"),
    proc(CMD, "cmd /d /c set /a 12345678-1"),
    proc(FAKE, r'w3wp.exe /d /c "echo SAFETEST> C:\Windows\TEMP\o_abc123.txt"',
         r"C:\Python\python.exe"),
    proc(r"C:\Windows\System32\findstr.exe", "findstr machineKey inert.txt"),
    proc(WINTEMP + r"\gp.exe", WINTEMP + r"\gp.exe"),
    proc(r"C:\Windows\System32\schtasks.exe", "schtasks /create /tn SysSh2", CMD),
]
EVENTS = {
    "process_creation": PROC_EVENTS,
    "file_event": [
        {"Image": CMD, "TargetFilename": WINTEMP + r"\o_abc123.txt"},
        {"Image": FAKE, "TargetFilename": r"C:\Temp\nemlive\inert.aspx"},
    ],
    "image_load": [{"Image": FAKE, "ImageLoaded":
                    r"C:\Windows\Temporary ASP.NET Files\inert\App_Web_inert.dll"}],
    "windefend": [{"EventID": "1116", "ThreatName": "Exploit:Script/IISNemes.INERT"}],
    "security": [
        {"EventID": "4698", "TaskName": "\\SysSh2"},
        {"EventID": "4663", "ProcessName": FAKE, "AccessList": "%%4416",
         "ObjectName": r"C:\Windows\WinSxS\inert\aspnet_webadmin\default.aspx"},
    ],
    "system": [{"EventID": "7045", "Provider_Name": "Service Control Manager",
                "ServiceName": "zc00000000000000"}],
}
BENIGN = {
    "process_creation": [
        proc(CMD, "cmd /c dir", r"C:\Windows\explorer.exe"),
        proc(r"C:\Windows\System32\whoami.exe", "whoami", CMD),
    ],
    "file_event": [{"Image": CMD, "TargetFilename": r"C:\Users\a\notes.txt"}],
    "image_load": [{"Image": CMD, "ImageLoaded": r"C:\Windows\System32\kernel32.dll"}],
    "windefend": [{"EventID": "1116", "ThreatName": "Virus:DOS/EICAR_Test_File"}],
    "security": [{"EventID": "4698", "TaskName": "\\Backup"}],
    "system": [{"EventID": "7045", "Provider_Name": "Service Control Manager",
                "ServiceName": "Spooler"}],
}

# ---------------------------------------------------------------- tiny Sigma evaluator
def match_value(actual, expected, mods):
    expected = str(expected)
    if "re" in mods:
        return re.search(expected, actual, re.I if "i" in mods else 0) is not None
    a, e = actual.lower(), expected.lower()
    if "contains" in mods:
        return e in a
    if "endswith" in mods:
        return a.endswith(e)
    if "startswith" in mods:
        return a.startswith(e)
    return a == e

def match_selection(sel, event):
    if isinstance(sel, list):
        return any(match_selection(s, event) for s in sel)
    if not isinstance(sel, dict):
        raise ValueError("keyword selections not supported")
    for key, expected in sel.items():
        field, *mods = key.split("|")
        if set(mods) - {"contains", "endswith", "startswith", "re", "i", "all"}:
            raise ValueError("unsupported modifier in " + key)
        values = expected if isinstance(expected, list) else [expected]
        combine = all if "all" in mods else any
        actual = event.get(field)
        if actual is None or not combine(match_value(actual, v, mods) for v in values):
            return False
    return True

def sigma_match(rule, event):
    det = dict(rule["detection"])
    condition = det.pop("condition")
    results = {name: match_selection(sel, event) for name, sel in det.items()}

    def group(m):
        pat = re.escape(m.group(2)).replace(r"\*", ".*")
        hits = [v for k, v in results.items() if re.fullmatch(pat, k)]
        return str(all(hits) if m.group(1) == "all" else any(hits))

    expr = re.sub(r"\b(all|1) of ([\w*]+)", group, condition)
    expr = re.sub(r"\b\w+\b", lambda m: m.group(0) if m.group(0) in
                  ("and", "or", "not", "True", "False") else str(results[m.group(0)]), expr)
    if not re.fullmatch(r"(?:True|False|and|or|not|[()\s])+", expr):
        raise ValueError("unsupported condition: " + condition)
    return eval(expr)  # only booleans and operators reach this line

def load_sigma(root):
    rules = []
    for repo, sub in SIGMA_DIRS.items():
        for path in sorted((root / repo / sub).rglob("*.yml")):
            for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
                if not doc or not ("detection" in doc or "correlation" in doc):
                    continue
                source = doc.get("logsource", {})
                key = ("correlation" if "correlation" in doc
                       else source.get("category") or source.get("service"))
                rules.append((repo, doc["title"], key, doc))
    return rules

def correlate(rules, doc, events):
    """Two-rule temporal / temporal_ordered correlations."""
    corr = doc["correlation"]
    if corr["type"] not in ("temporal", "temporal_ordered") or len(corr["rules"]) != 2:
        raise ValueError("unsupported correlation")
    named = {d["name"]: d for _, _, _, d in rules if "name" in d}
    first, second = (named[n] for n in corr["rules"])
    window = timedelta(seconds=int(corr["timespan"].rstrip("s")))
    keys = [k for k in corr.get("group-by", []) if k != "ComputerName"]  # one host here
    ordered = sorted(events, key=lambda e: e.get("time", datetime.min))
    for i, a in enumerate(ordered):
        for j, b in enumerate(ordered):
            if i == j or (corr["type"] == "temporal_ordered" and j < i):
                continue
            gap = abs(b.get("time", datetime.min) - a.get("time", datetime.min))
            if (gap <= window and all(a.get(k) == b.get(k) for k in keys)
                    and sigma_match(first, a) and sigma_match(second, b)):
                return True
    return False

def run_sigma(rules, events_by_source):
    hits, errors = set(), []
    for repo, title, key, doc in rules:
        try:
            if key == "correlation":
                if correlate(rules, doc, events_by_source.get("process_creation", [])):
                    hits.add((repo, title))
            elif any(sigma_match(doc, e) for e in events_by_source.get(key, [])):
                hits.add((repo, title))
        except Exception as exc:
            errors.append(f"{repo}: {title}: {exc}")
    return hits, errors

def web_events(log_text):
    fields, events = [], []
    for line in log_text.split("\n"):      # not splitlines(): it would split on U+2028
        if line.startswith("#Fields:"):
            fields = line.split()[1:]
        elif line and not line.startswith("#"):
            events.append(dict(zip(fields, line.split(" "))))
    return events

# ---------------------------------------------------------------- offline test
def report(title, rules, hits):
    print(f"\n== {title}")
    for repo, name in sorted(rules):
        print(f"  [{'FIRED ' if (repo, name) in hits else 'silent'}] {repo}: {name}")

def offline(root, outdir):
    for name, text in {**FILES, **BENIGN_FILES}.items():
        (outdir / name).write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))

    all_yara, yara_hits, false_pos = set(), set(), []
    for repo, rel in YARA_FILES.items():
        path = root / repo / rel
        if not path.exists():
            print(f"!! missing {path} (download failed, or the repo layout changed)")
            continue
        compiled = yara.compile(filepath=str(path))
        all_yara |= {(repo, r.identifier) for r in compiled if not r.is_private}
        for name in [*FILES, *BENIGN_FILES]:
            try:
                data = (outdir / name).read_bytes()
            except OSError as exc:
                print(f"!! cannot read {name}: {exc} - your AV may have blocked it (check its log)")
                continue
            for m in compiled.match(data=data):
                if name in BENIGN_FILES:
                    false_pos.append(f"{repo}: {m.rule} on {name}")
                else:
                    yara_hits.add((repo, m.rule))
    report("YARA rules against inert files", all_yara, yara_hits)

    rules = load_sigma(root)
    hits, errors = run_sigma(rules, {**EVENTS, "webserver": web_events(FILES["u_ex_test.log"])})
    report("Sigma rules against synthetic events", {(r, t) for r, t, _, _ in rules}, hits)
    benign = {**BENIGN, "webserver": web_events(BENIGN_FILES["u_ex_benign.log"])}
    false_pos += [f"{r}: {t}" for r, t in run_sigma(rules, benign)[0]]

    print(f"\nTOTAL  YARA {len(yara_hits)}/{len(all_yara)}   Sigma {len(hits)}/{len(rules)}")
    print("== Benign controls:", "no matches" if not false_pos else "FALSE POSITIVES")
    for item in false_pos + errors:
        print("  " + item)
    print("Not included: file-hash YARA rules (they need the real malware)."
          f"\nTest files (current timestamps, for SIEM ingestion): {outdir}")

# ---------------------------------------------------------------- live test
def read_events(channel, ids, seconds):
    """Return events as dicts, or None if the channel cannot be read."""
    wanted = " or ".join(f"EventID={i}" for i in ids)
    query = f"*[System[({wanted}) and TimeCreated[timediff(@SystemTime) <= {int(seconds * 1000)}]]]"
    res = subprocess.run(["wevtutil", "qe", channel, "/q:" + query, "/f:xml"],
                         capture_output=True, encoding="utf-8", errors="replace")
    if res.returncode != 0:
        return None
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    events = []
    for ev in ET.fromstring(f"<r>{res.stdout}</r>").iter(ns + "Event"):
        data = {d.get("Name"): d.text or "" for d in ev.iter(ns + "Data")}
        data["EventID"] = ev.find(f"{ns}System/{ns}EventID").text
        data["Provider_Name"] = ev.find(f"{ns}System/{ns}Provider").get("Name")
        stamp = ev.find(f"{ns}System/{ns}TimeCreated").get("SystemTime")
        data["time"] = datetime.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S")
        events.append(data)
    return events

def run_case(results, label, expect, cmdline):
    when = datetime.now().isoformat(timespec="seconds")
    try:
        rc = subprocess.run(cmdline, capture_output=True, timeout=30).returncode
        status = f"ran (exit {rc})"
    except (OSError, subprocess.TimeoutExpired) as exc:
        status = f"BLOCKED/FAILED: {exc}"
    print(f"  {status}: {label}")
    results.append([when, label, expect, status, ""])
    time.sleep(2)

def local_web(results, port):
    """Loopback only. File names only: no traversal, breakout characters or code."""
    for path in ("/cache_y3rso1.aspx", "/aspnet_client/_vti_0a1b2c.aspx"):
        when = datetime.now().isoformat(timespec="seconds")
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            conn.request("GET", path, headers={"User-Agent": "INERT-DETECTION-TEST"})
            status = f"sent (HTTP {conn.getresponse().status})"
            conn.close()
        except (OSError, http.client.HTTPException) as exc:
            status = f"FAILED: {exc}"
        print(f"  {status}: GET {path}")
        results.append([when, f"GET {path}", "reported loader route (web log)", status, ""])

def load_inert_dll(results, work, windir, made):
    """Compile an empty class, then have a PowerShell copy named w3wp.exe load it."""
    real = windir / r"System32\WindowsPowerShell\v1.0\powershell.exe"
    folder = work / "Temporary ASP.NET Files" / "inert"
    dll, host = folder / "App_Web_bastest.dll", work / "ps" / "w3wp.exe"
    folder.mkdir(parents=True)
    host.parent.mkdir()
    # Two marker strings, no methods: loading it runs nothing
    source = ('public class App_Web_bastest { public static readonly string A = "winsxs"; '
              'public static readonly string B = "aspnet_webadmin"; }')
    quoted = str(dll).replace("'", "''")
    flags = ["-NoProfile", "-NonInteractive", "-Command"]
    subprocess.run([str(real), *flags, f"Add-Type -TypeDefinition '{source}' "
                    f"-OutputAssembly '{quoted}' -OutputType Library"],
                   capture_output=True, timeout=60)
    if not dll.exists():
        print("  FAILED: could not compile the inert DLL (PowerShell restricted or blocked)")
        results.append(["", "inert App_Web DLL load", "App_Web load by w3wp", "NOT RUN", ""])
        return None
    shutil.copy(real, host)
    made.extend([dll, host])
    run_case(results, "inert App_Web DLL loaded by w3wp", "App_Web load by w3wp; YARA on DLL",
             [str(host), *flags, f"[Reflection.Assembly]::LoadFile('{quoted}') | Out-Null"])
    return dll

def yara_on(root, path):
    hits = []
    for repo, rel in YARA_FILES.items():
        if (root / repo / rel).exists():
            rules = yara.compile(filepath=str(root / repo / rel))
            hits += [f"{repo}: {m.rule}" for m in rules.match(data=path.read_bytes())]
    return hits

def live(root, assume_yes, system_changes, hold=0, web_port=None):
    if os.name != "nt":
        sys.exit("--live only runs on Windows.")
    print("Live mode WILL look like an intrusion to your EDR. It may alert your SOC or isolate\n"
          "the machine. Use a test VM, get written approval, and tell the SOC the time window.")
    if system_changes:
        print("It also adds a task 'SysSh2' and a service 'zc00000000000000', never\n"
              "started, both deleted afterwards.")
    if not assume_yes and input("Type RUN to continue: ") != "RUN":
        sys.exit("Cancelled.")

    work = Path(tempfile.mkdtemp(prefix="nemlive_"))
    fake = work / "w3wp.exe"
    windir = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    token = "".join(random.choices(string.ascii_lowercase + string.digits, k=6))
    out = windir / "Temp" / f"o_{token}.txt"
    tool = windir / "Temp" / "gp.exe"
    vbc = windir / r"Microsoft.NET\Framework64\v4.0.30319\vbc.exe"
    task, service = "SysSh2", "zc00000000000000"
    staging = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / (
        "DeviceHealth_" + "".join(random.choices("0123456789abcdef", k=10)))
    msbuild = vbc.parent / "MSBuild.exe"
    made, results, start = [], [], time.time()
    try:
        shutil.copy(windir / r"System32\cmd.exe", fake)
        made.append(fake)
        (work / "inert.txt").write_text("INERT TEST FILE\n")
        run = f'"{fake}" /d /c '
        if vbc.exists():   # one w3wp starts both; /? only prints help, nothing is compiled
            run_case(results, "vbc.exe then whoami from one w3wp", "VB.NET compiler; correlations",
                     run + f'"{vbc} /? "Temporary ASP.NET Files" & whoami"')
        run_case(results, "shell/recon child of w3wp", "w3wp spawns shell or recon", run + "whoami")
        run_case(results, "discovery chain (hostname, ipconfig, tasklist, netstat)",
                 "w3wp spawns shell or recon", run + '"hostname & ipconfig & tasklist & netstat -ano"')
        run_case(results, "execution canary", "execution canary",
                 run + '"cmd /d /c echo NEMESIIS-RCE:SAFETEST"')
        run_case(results, "arithmetic canary", "execution canary",
                 run + '"cmd /d /c set /a 12345678-1"')
        run_case(results, "machineKey search", "machine key or secret search",
                 run + f'findstr machineKey "{work / "inert.txt"}"')
        if not out.exists():
            made.append(out)
            run_case(results, "output file in Windows Temp", "run-and-read-back; staging files",
                     run + f'"echo SAFETEST> {out}"')
        run_case(results, "inert .aspx written by w3wp (temp folder, not served)",
                 "script file written by IIS worker", run + f'"echo INERT> {work / "inert.aspx"}"')
        if tool.exists():
            print(f"  !! {tool} already exists. Do not ignore this: investigate it.")
        else:   # a copy of whoami.exe under a name the rule watches
            shutil.copy(windir / r"System32\whoami.exe", tool)
            made.append(tool)
            run_case(results, "whoami copied as gp.exe", "post-exploitation tool path",
                     run + str(tool))
        # Inert files under reported names; existing files are never touched
        for name in ("cs.out", "px.txt"):
            target = windir / "Temp" / name
            if target.exists():
                print(f"  !! {target} already exists. Investigate it.")
            else:
                made.append(target)
                run_case(results, f"inert staging file {name}", "reported staging files",
                         run + f'"echo INERT> {target}"')
        keyed = work / "aspnet_client" / "_vti_0a1b2c.aspx"
        keyed.parent.mkdir()
        run_case(results, "inert keyed web-shell name (temp folder)", "web script / keyed name",
                 run + f'"echo INERT> {keyed}"')
        srv = work / "srv.exe"
        shutil.copy(windir / r"System32\cmd.exe", srv)
        made.append(srv)
        run_case(results, "inert sh.aspx written by srv.exe copy", "web script / keyed name",
                 f'"{srv}" /d /c "echo INERT> {work / "sh.aspx"}"')
        staging.mkdir()
        made.append(staging / "project.xml")
        run_case(results, "inert project.xml in ProgramData", "reported staging files",
                 run + f'"echo INERT> {staging / "project.xml"}"')
        if msbuild.exists():   # /version prints the version and builds nothing
            run_case(results, "MSBuild /version naming the staging path", "task or MSBuild staging",
                     f'"{msbuild}" /nologo /version {staging / "project.xml"}')
        pages = [f for d in (windir / "WinSxS").glob("*aspnet_webadmin*")
                 for f in d.rglob("default.aspx")]
        if pages:              # read only
            run_case(results, "w3wp reads WinSxS webadmin page",
                     "WinSxS read (needs audit SACL)", run + f'"type "{pages[0]}" >nul"')
        dll = load_inert_dll(results, work, windir, made)
        if dll:
            print("  YARA on the dropped DLL: " + (", ".join(yara_on(root, dll)) or "no match"))
        if web_port:
            local_web(results, web_port)
        if system_changes:
            exists = lambda cmd: subprocess.run(cmd, capture_output=True).returncode == 0
            if exists(["schtasks", "/query", "/tn", task]):
                print(f"  !! task {task} already exists. Investigate: possible real compromise.")
            else:
                try:
                    run_case(results, "scheduled task created, never run", "reported scheduled task",
                             f'schtasks /create /tn {task} /tr "cmd /c exit" /sc once /st 00:00')
                finally:
                    subprocess.run(["schtasks", "/delete", "/tn", task, "/f"], capture_output=True)
            if exists(["sc", "query", service]):
                print(f"  !! service {service} already exists. Investigate it.")
            else:
                try:
                    run_case(results, "service installed, never started", "zc service install",
                             f'sc create {service} binPath= "cmd /c exit" start= demand')
                finally:
                    subprocess.run(["sc", "delete", service], capture_output=True)
    except OSError as exc:
        print(f"Setup blocked: {exc}  <- likely your EDR/AV; check its console.")
    finally:
        if hold and work.exists():
            for name, data in FILES.items():
                (work / name).write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
            print(f"Holding {hold}s for scans. Folder: {work}")
            try:
                time.sleep(hold)
            except KeyboardInterrupt:
                print("Cleaning up now.")
        time.sleep(5)
        for p in made:
            try:
                p.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                print(f"  remove manually: {p} ({exc})")
        for folder in (work, staging):
            shutil.rmtree(folder, ignore_errors=True)
        left = [str(p) for p in [*made, work, staging] if p.exists()]
        print("Cleanup: " + ("LEFT BEHIND: " + ", ".join(left) if left else "all test items removed"))

    sheet = HERE / "nemesiis_live_results.csv"
    with sheet.open("w", newline="", encoding="utf-8") as fh:
        csv.writer(fh).writerows(
            [["local_time", "test", "expected_rule", "status", "alert_seen_in_console"]] + results)
    print(f"\nTest window: {time.ctime(start)} to {time.ctime()}  host: "
          f"{os.environ.get('COMPUTERNAME')}\nFill in the alert column: {sheet}")

    age = time.time() - start + 10
    sysmon = read_events("Microsoft-Windows-Sysmon/Operational", [1, 7, 11], age)
    markers = (work.name.lower(), token, task.lower(), service, staging.name.lower(),
               r"temp\cs.out", r"temp\px.txt")
    mine = [e for e in sysmon or [] if any(m in " ".join(
        e.get(k, "") for k in ("Image", "ParentImage", "CommandLine", "TargetFilename", "ImageLoaded")).lower()
        for m in markers)]
    seen = {
        "process_creation": [e for e in mine if e["EventID"] == "1"],
        "file_event": [e for e in mine if e["EventID"] == "11"],
        "image_load": [e for e in mine if e["EventID"] == "7"],
        "security": [e for e in read_events("Security", [4698, 4663], age) or []
                     if task in e.get("TaskName", "")
                     or work.name.lower() in e.get("ProcessName", "").lower()],
        "system": [e for e in read_events("System", [7045], age) or []
                   if e.get("ServiceName") == service],
    }
    if not any(seen.values()):
        print("No matching events read (no Sysmon, not Administrator, or auditing is off).")
        return
    rules = load_sigma(root)
    hits, errors = run_sigma(rules, seen)
    report("Sigma rules against real events from this run", {
        (r, t) for r, t, k, _ in rules if k in seen or k == "correlation"}, hits)
    print("\n".join(errors))
    print("\nFIRED here means the telemetry exists and matches. Only your SIEM/EDR console "
          "shows whether an alert was raised.")

def fetch_rules(root):
    """Get the latest rules; fall back to the local copy if that fails."""
    root.mkdir(parents=True, exist_ok=True)
    for name, url in REPOS.items():
        dest = root / name
        cmd = (["git", "-C", str(dest), "pull", "-q", "--ff-only"] if dest.exists()
               else ["git", "clone", "-q", "--depth", "1", url, str(dest)])
        try:
            ok = subprocess.run(cmd).returncode == 0
        except FileNotFoundError:
            ok = False
            print("!! git is not installed")
        if not ok:
            print(f"!! could not update {name}; "
                  + ("using the local copy" if dest.exists() else "its rules are skipped"))
    if not any((root / repo / rel).exists() for repo, rel in YARA_FILES.items()):
        sys.exit("No rules available. Install git, check internet access and run again.")

def iis_port():
    """Return IIS_PORT only if an IIS server answers on this machine."""
    if not IIS_PORT:
        return None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", IIS_PORT, timeout=5)
        conn.request("HEAD", "/")
        server = conn.getresponse().getheader("Server", "")
        conn.close()
    except (OSError, http.client.HTTPException):
        server = ""
    if "IIS" in server:
        return IIS_PORT
    print(f"No local IIS found on port {IIS_PORT}: web requests skipped.")
    return None

def main():
    root = HERE / "nemesiis_rules"
    fetch_rules(root)
    print("Rule versions (review changes before trusting them):")
    for name in REPOS:
        try:
            res = subprocess.run(["git", "-C", str(root / name), "log", "-1", "--format=%h %cs"],
                                 capture_output=True, text=True)
            version = res.stdout.strip()
        except FileNotFoundError:
            version = ""
        print(f"  {name}: {version or 'unknown'}")

    outdir = HERE / "nemesiis_test_files"
    outdir.mkdir(exist_ok=True)
    offline(root, outdir)

    if not RUN_LIVE_TEST:
        return
    if os.name != "nt":
        print("\nLive test skipped: it only runs on Windows.")
        return
    import ctypes
    admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    if not admin:
        print("\nNot Administrator: task/service tests and event read-back will be skipped or limited.")
    print()
    live(root, False, SYSTEM_CHANGES and admin, HOLD_SECONDS, iis_port())

if __name__ == "__main__":
    main()
