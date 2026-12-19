#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Miner Hunter 1.1.0  -  finds hidden crypto miners on your Windows PC.

Double-click MinerHunter.pyw (needs Python 3.10+). It installs 'psutil' by itself
the first time. Press "Scan my PC". Nothing is ever deleted without you clicking
and confirming, and nothing is sent anywhere.
"""
import os, sys, re, time, json, queue, threading, subprocess, hashlib, difflib
import webbrowser, datetime, collections, traceback
from concurrent.futures import ThreadPoolExecutor

APP = "Miner Hunter"
VERSION = "1.1.0"
KOFI_URL = "https://ko-fi.com/voltbench"
GITHUB_URL = "https://github.com/h6frfm866w-web/miner-hunter"
SENS_K = 1.0   # sensitivity: <1 = stricter, >1 = more relaxed
IS_WIN = os.name == "nt"

# --------------------------------------------------------------------------- #
#  First-run: make sure psutil exists
# --------------------------------------------------------------------------- #
try:
    import psutil
except ImportError:                                            # pragma: no cover
    try:
        import tkinter as _tk
        from tkinter import messagebox as _mb
        _r = _tk.Tk(); _r.withdraw()
        _mb.showinfo(APP, "First start: installing one small helper (psutil).\n"
                          "This takes a few seconds. Click OK.")
        _r.destroy()
    except Exception:
        pass
    subprocess.call([sys.executable, "-m", "pip", "install", "--quiet", "psutil"],
                    creationflags=0x08000000 if IS_WIN else 0)
    import psutil

if IS_WIN:
    import ctypes
    import winreg
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass

# --------------------------------------------------------------------------- #
#  Knowledge: what miners look like
# --------------------------------------------------------------------------- #
MINER_NAMES = (r"xmrig|xmr-?stak|xmrstak|nicehash|nbminer|t-rex|phoenixminer|ethminer|ethdcrminer|"
               r"lolminer|gminer|teamredminer|cgminer|bfgminer|sgminer|cpuminer|minerd|bzminer|"
               r"srbminer|ccminer|nanominer|kryptex|minergate|honeyminer|multiminer|easyminer|"
               r"wildrig|onezerominer|nheqminer|hellminer|cryptonight|ewbf|zecminer|nimiq|"
               r"cudominer|awesomeminer|nicehashminer|excavator\.exe|xmr-?miner|btcminer|"
               r"bitcoinminer|coinminer|cryptominer|kdevtmpfsi|kinsing")
RE_MINER_NAME = re.compile(r"(?<![a-z])(" + MINER_NAMES + r")", re.I)
RE_GENERIC_MINER = re.compile(r"miner", re.I)

POOLS = ["nanopool", "2miners", "ethermine", "f2pool", "hashvault", "supportxmr", "moneroocean",
         "minexmr", "nicehash", "antpool", "viabtc", "poolin.", "slushpool", "braiins", "unmineable",
         "herominers", "flexpool", "crazypool", "miningpoolhub", "zpool.ca", "zergpool",
         "prohashing", "mining-dutch", "c3pool", "xmrpool", "dwarfpool", "hiveon", "minergate",
         "pool.binance", "luckpool", "woolypooly", "ezil.me", "sparkpool", "ethpool", "kryptex.network",
         "pool.kryptex", "miningocean", "xmr.pool", "monerohash", "moneroocean", "pool.minergate",
         "stratum", "cryptonight", "randomx", "mineropolis", "poolbinance", "miner.rocks",
         "kaspa-pool"]
RE_POOL = re.compile("|".join(re.escape(p) for p in POOLS), re.I)

RE_STRATUM = re.compile(r"stratum2?\+(tcp|ssl|tls)://|stratum2?://", re.I)
RE_FLAGS = re.compile(
    r"(--donate-level|--algo[= ]|--cpu-priority|--randomx|--rig-id|--nicehash|--cuda-loader|"
    r"--opencl-loader|--coin[= ]|--max-cpu-usage|--cpu-max-threads-hint|--pool[= ]|"
    r"(?<![\w-])-a\s+(rx/|randomx|kawpow|ethash|etchash|autolykos|cn/|scrypt|sha256|x16r|equihash|"
    r"yescrypt|argon2|cryptonight))", re.I)
RE_XMR = re.compile(r"(?<![A-Za-z0-9])4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?![A-Za-z0-9])")
RE_BTC_BECH = re.compile(r"(?<![A-Za-z0-9])bc1[ac-hj-np-z02-9]{11,71}(?![A-Za-z0-9])")
RE_BTC_FLAG = re.compile(r"(-u|--user|--wallet|--address)[ =]+[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b")
RE_ETH = re.compile(r"(?<![0-9a-fA-Fx])0x[a-fA-F0-9]{40}(?![0-9a-fA-F])")
RE_PS_ENC = re.compile(r"(-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,})", re.I)
RE_PS_DL = re.compile(r"(downloadstring|downloadfile|invoke-webrequest|\biwr\b|\biex\b|bitsadmin|"
                      r"certutil.*-urlcache|mshta\s+http|regsvr32.*/i:http)", re.I)
RE_PS_HIDDEN = re.compile(r"-w(indowstyle)?\s+hidden", re.I)

MINING_PORTS = {3333, 4444, 5555, 7777, 14433, 14444, 45560, 45700, 3032, 9999, 10343, 10128}

# Windows programs that criminals like to copy the name of
SYSTEM_NAMES = {"svchost.exe", "csrss.exe", "lsass.exe", "winlogon.exe", "services.exe", "smss.exe",
                "explorer.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe", "runtimebroker.exe",
                "wininit.exe", "spoolsv.exe", "searchindexer.exe", "audiodg.exe", "dwm.exe",
                "sihost.exe", "fontdrvhost.exe", "wmiprvse.exe", "ctfmon.exe", "taskmgr.exe",
                "lsm.exe", "msmpeng.exe", "searchapp.exe"}
LOOKALIKE_BASE = [n[:-4] for n in SYSTEM_NAMES]

COMMON_HEAVY = {"system idle process", "system", "msmpeng.exe", "dwm.exe", "vmmem", "vmmemwsl",
                "tiworker.exe", "trustedinstaller.exe", "compattelrunner.exe", "searchindexer.exe",
                "memory compression", "registry", "mpdefendercoreservice.exe", "securityhealthservice.exe",
                "wmiprvse.exe", "audiodg.exe"}
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe",
            "iexplore.exe", "opera_gx.exe", "chromium.exe", "arc.exe"}

TRUSTED_PUBLISHERS = ("microsoft", "nvidia", "advanced micro devices", "intel", "google", "mozilla",
                      "valve", "epic games", "discord", "adobe", "apple", "brave software",
                      "opera", "obs", "hp inc", "hewlett", "dell", "lenovo", "asus", "logitech",
                      "realtek", "corsair", "steelseries", "razer", "spotify", "zoom", "slack")

# --------------------------------------------------------------------------- #
#  Small helpers
# --------------------------------------------------------------------------- #
def data_dir():
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~/.local/share")
    d = os.path.join(base, "MinerHunter")
    try:
        os.makedirs(d, exist_ok=True)
    except Exception:
        d = os.path.expanduser("~")
    return d


def log_action(text):
    try:
        with open(os.path.join(data_dir(), "actions.log"), "a", encoding="utf-8") as f:
            f.write(f"{datetime.datetime.now().isoformat(timespec='seconds')}  {text}\n")
    except Exception:
        pass


DEFAULT_CFG = {"theme": "dark", "mode": "quick", "watch": False, "watch_min": 5, "sens": "normal",
               "autoscan": False, "agreed": False, "agreed_at": "", "ignore": []}
SENS_MAP = {"relaxed": 1.5, "normal": 1.0, "strict": 0.7}


def load_cfg():
    cfg = dict(DEFAULT_CFG)
    try:
        with open(os.path.join(data_dir(), "settings.json"), "r", encoding="utf-8") as f:
            cfg.update(json.load(f))
    except Exception:
        pass
    return cfg


def save_cfg(cfg):
    try:
        with open(os.path.join(data_dir(), "settings.json"), "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
    except Exception:
        pass


def is_admin():
    if not IS_WIN:
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def ps(script, timeout=45):
    """Run a PowerShell snippet with no window and return its text output."""
    if not IS_WIN:
        return ""
    try:
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
             "[Console]::OutputEncoding=[Text.Encoding]::UTF8;" + script],
            capture_output=True, text=True, timeout=timeout, startupinfo=si,
            creationflags=0x08000000, encoding="utf-8", errors="replace")
        return r.stdout or ""
    except Exception:
        return ""


def run_hidden(args, timeout=30):
    try:
        kw = {}
        if IS_WIN:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = 0
            kw = dict(startupinfo=si, creationflags=0x08000000)
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                           encoding="utf-8", errors="replace", **kw)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return 1, str(e)


def lower_path(p):
    return (p or "").replace("/", "\\").lower()


# --------------------------------------------------------------------------- #
#  Scoring
# --------------------------------------------------------------------------- #
class Reasons:
    def __init__(self):
        self.items = []          # (points, text, strong)

    def add(self, pts, text, strong=False):
        self.items.append((pts, text, strong))

    @property
    def strong(self):
        return any(s for _, _, s in self.items)

    @property
    def score(self):
        return max(0, min(100, sum(p for p, _, _ in self.items)))


def analyze_text(text, r, what="its start-up command"):
    """Look for mining fingerprints in any command line / task / service command."""
    if not text:
        return
    t = text
    if RE_STRATUM.search(t):
        r.add(85, f"Connects to a mining pool (a 'stratum' address is in {what}).", True)
    m = RE_POOL.search(t)
    if m and not RE_STRATUM.search(t) and m.group(0).lower() not in ("stratum", "randomx", "cryptonight"):
        r.add(80, f"Points at a known mining pool ('{m.group(0)}') in {what}.", True)
    if RE_FLAGS.search(t):
        r.add(60, f"Has mining settings (like --algo, --donate-level or -a randomx) in {what}.", True)
    if RE_XMR.search(t):
        r.add(75, f"A Monero wallet address is in {what}.", True)
    if RE_BTC_BECH.search(t) or RE_BTC_FLAG.search(t):
        r.add(70, f"A Bitcoin wallet address is in {what}.", True)
    if RE_ETH.search(t):
        r.add(45, f"A crypto wallet address (0x...) is in {what}.", False)
    mm = RE_MINER_NAME.search(t)
    if mm:
        r.add(60, f"The name of a known miner ('{mm.group(0)}') appears in {what}.", True)
    if RE_PS_ENC.search(t):
        r.add(35, f"Runs a hidden, scrambled PowerShell command ({what}). Malware often does this.", False)
    if RE_PS_DL.search(t):
        r.add(30, f"Downloads and runs something from the internet ({what}).", False)
    if RE_PS_HIDDEN.search(t):
        r.add(10, f"Starts with a hidden window ({what}).", False)


def location_points(path, r):
    p = lower_path(path)
    if not p:
        return
    if any(s in p for s in ("\\temp\\", "\\users\\public\\", "\\$recycle.bin\\", "\\windows\\debug\\",
                            "\\windows\\tasks\\", "\\windows\\fonts\\", "\\perflogs\\", "\\intel\\logs\\")):
        r.add(18, "Runs from a hiding spot (Temp, Public, Recycle Bin or similar) instead of a normal install folder.")
    elif "\\downloads\\" in p:
        r.add(10, "Runs straight from your Downloads folder.")
    elif "\\programdata\\" in p and "\\microsoft\\" not in p:
        r.add(8, "Runs from ProgramData, a favourite hiding spot for unwanted programs.")
    elif "\\appdata\\roaming\\" in p:
        r.add(5, "Runs from AppData\\Roaming.")


def name_points(name, exe, r):
    base = (name or os.path.basename(exe or "")).lower()
    exe_l = lower_path(exe)
    if RE_MINER_NAME.search(base):
        r.add(90, f"Its name ('{base}') matches a known crypto miner.", True)
    elif RE_GENERIC_MINER.search(base):
        r.add(50, f"Its name ('{base}') contains the word 'miner'.", False)
    if base in SYSTEM_NAMES and exe_l:
        ok = exe_l.startswith(("c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\windows\\explorer.exe",
                               "c:\\program files\\windowsapps\\", "c:\\windows\\systemapps\\",
                               "c:\\programdata\\microsoft\\windows defender\\", "c:\\program files\\windows defender\\"))
        sysdrive = os.environ.get("SystemRoot", "c:\\windows").lower() + "\\"
        if exe_l.startswith(sysdrive):
            ok = True
        if not ok:
            r.add(75, f"Pretends to be the Windows program '{base}' but is NOT in the Windows folder.", True)
    elif base.endswith(".exe") and base not in SYSTEM_NAMES:
        stem = base[:-4]
        near = difflib.get_close_matches(stem, LOOKALIKE_BASE, n=1, cutoff=0.8)
        if near and stem != near[0] and not exe_l.startswith(("c:\\windows\\", "c:\\program files")):
            r.add(40, f"Its name looks like a copy of the Windows program '{near[0]}.exe'.", False)


def evaluate(rec, sig=None, pool_ips=None):
    """rec -> (score, reasons, strong). Pure function: easy to test."""
    r = Reasons()
    name, exe = rec.get("name", ""), rec.get("exe", "")
    name_points(name, exe, r)
    seen = set()
    for c in rec.get("cmds", []):
        if c in seen:
            continue
        seen.add(c)
        analyze_text(c, r, "its command line")
    # a miner name in the exe path, e.g. C:\xmrig\something.exe
    if exe and RE_MINER_NAME.search(lower_path(exe)) and not any("known miner" in t for _, t, _ in r.items):
        r.add(55, "It lives in a folder named after a known miner.", True)
    location_points(exe, r)

    # network
    pool_hit = None
    port_hit = None
    for ip, port in rec.get("conns", []):
        if pool_ips and ip in pool_ips:
            pool_hit = (ip, pool_ips[ip])
        elif port in MINING_PORTS and not ip.startswith(("10.", "192.168.", "127.", "172.16.", "::1")):
            port_hit = (ip, port)
    if pool_hit:
        r.add(80, f"Is connected right now to a mining pool ({pool_hit[1]}).", True)
    elif port_hit:
        r.add(20, f"Is connected to {port_hit[0]} on port {port_hit[1]}, a port miners often use.")

    # resource use
    common = (name or "").lower() in COMMON_HEAVY
    cpu_min, cpu_avg = rec.get("cpu_min", 0.0), rec.get("cpu_avg", 0.0)
    gpu_tot, gpu_cmp = rec.get("gpu", 0.0), rec.get("gpu_compute", 0.0)
    has_win = rec.get("has_window", True)
    res_pts = 0
    if not common:
        k = SENS_K
        if cpu_min >= 40 * k:
            r.add(35, f"Uses about {cpu_avg:.0f}% of your whole CPU, non-stop.")
            res_pts = 35
        elif cpu_min >= 25 * k:
            r.add(25, f"Uses about {cpu_avg:.0f}% of your whole CPU, non-stop.")
            res_pts = 25
        elif cpu_min >= 12 * k:
            r.add(10, f"Keeps your CPU busy (about {cpu_avg:.0f}%) the whole time.")
            res_pts = 10
        if gpu_cmp >= 25 * k:
            r.add(35, f"Is doing heavy number-crunching on your graphics card ({gpu_cmp:.0f}%), the kind of work miners do.")
            res_pts += 35
        elif gpu_tot >= 60 and not has_win:
            r.add(20, f"Is using {gpu_tot:.0f}% of your graphics card with no window open.")
            res_pts += 20
        elif gpu_tot >= 60:
            r.add(0, f"Uses {gpu_tot:.0f}% of your graphics card (normal for a game or video editor).")
        if not has_win and (cpu_min >= 12 * k or gpu_tot >= 25 * k):
            r.add(10, "Has no visible window, so you would not notice it running.")
    if (name or "").lower() in BROWSERS and (cpu_min >= 12 * k or gpu_tot >= 40):
        r.add(0, "This is your web browser. A website tab could be mining. In Edge or Chrome press "
                 "Shift+Esc to see which tab is using the CPU, then close it.")

    # signature
    if sig:
        status, pub = sig
        pub_l = (pub or "").lower()
        if status == "NotSigned":
            if res_pts or r.score >= 10:
                r.add(10, "Has no digital signature (no publisher vouches for it).")
        elif status not in ("Valid", ""):
            r.add(20, f"Its digital signature is broken or fake ({status}).", True)
        elif status == "Valid" and not r.strong:
            if any(t in pub_l for t in TRUSTED_PUBLISHERS):
                r.add(-60, f"Properly signed by {pub}.")
            else:
                r.add(-15, f"Properly signed by {pub}.")
    score = r.score
    return score, r, r.strong


def risk_label(score):
    if score >= 80:
        return "LIKELY MINER"
    if score >= 45:
        return "SUSPICIOUS"
    if score >= 20:
        return "WORTH A LOOK"
    return "OK"


def risk_level(score):
    return 3 if score >= 80 else 2 if score >= 45 else 1 if score >= 20 else 0


# --------------------------------------------------------------------------- #
#  Data collection (Windows parts return nothing on other systems)
# --------------------------------------------------------------------------- #
def visible_window_pids():
    pids = set()
    if not IS_WIN:
        return pids
    try:
        user32 = ctypes.windll.user32
        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

        def cb(hwnd, lp):
            try:
                if user32.IsWindowVisible(hwnd) and user32.GetWindowTextLengthW(hwnd) > 0:
                    pid = ctypes.c_ulong()
                    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                    pids.add(pid.value)
            except Exception:
                pass
            return True
        user32.EnumWindows(WNDENUMPROC(cb), 0)
    except Exception:
        pass
    return pids


def gpu_usage(samples, interval):
    """pid -> (total %, compute %) using Windows GPU performance counters."""
    out = {}
    if not IS_WIN:
        return out
    txt = ps("$ErrorActionPreference='SilentlyContinue';"
             f"(Get-Counter '\\GPU Engine(*)\\Utilization Percentage' -SampleInterval {interval} -MaxSamples {samples})"
             ".CounterSamples | Where-Object {$_.CookedValue -gt 0.3} | "
             "ForEach-Object { $_.InstanceName + '|' + [math]::Round($_.CookedValue,1) }",
             timeout=samples * interval + 40)
    per = collections.defaultdict(lambda: collections.defaultdict(float))
    for line in txt.splitlines():
        m = re.match(r"pid_(\d+)_.*engtype_([A-Za-z0-9_ ]+)\|([\d.,]+)", line.strip())
        if m:
            try:
                per[int(m.group(1))][m.group(2).lower()] += float(m.group(3).replace(",", "."))
            except ValueError:
                pass
    for pid, eng in per.items():
        eng = {k: v / max(1, samples) for k, v in eng.items()}
        total = max(eng.values()) if eng else 0
        comp = max([v for k, v in eng.items() if k.startswith(("compute", "cuda"))] or [0])
        out[pid] = (min(total, 100.0), min(comp, 100.0))
    return out


def dns_pool_hits():
    """Names in the DNS cache that look like mining pools -> {ip: name}, [names]."""
    ips, names = {}, set()
    txt = ps("$ErrorActionPreference='SilentlyContinue'; Get-DnsClientCache | "
             "ForEach-Object { $_.Entry + '|' + $_.Data }", timeout=30)
    for line in txt.splitlines():
        if "|" not in line:
            continue
        entry, data = line.strip().split("|", 1)
        if RE_POOL.search(entry) and entry.lower() not in ("stratum",):
            names.add(entry.lower())
            if re.match(r"^[\d.]+$|^[0-9a-fA-F:]+$", data):
                ips[data] = entry.lower()
    return ips, sorted(names)


def get_signatures(paths):
    out = {}
    paths = [p for p in dict.fromkeys(paths) if p and os.path.exists(p)]
    if not IS_WIN or not paths:
        return out
    arr = ",".join("'" + p.replace("'", "''") + "'" for p in paths[:60])
    txt = ps("$ErrorActionPreference='SilentlyContinue'; @(" + arr + ") | ForEach-Object { "
             "$s=Get-AuthenticodeSignature -LiteralPath $_; $c=''; "
             "if($s.SignerCertificate){$c=$s.SignerCertificate.Subject}; $_ + '|' + $s.Status + '|' + $c }",
             timeout=60)
    for line in txt.splitlines():
        parts = line.rsplit("|", 2)
        if len(parts) == 3:
            pub = ""
            m = re.search(r'CN=("([^"]+)"|[^,]+)', parts[2])
            if m:
                pub = (m.group(2) or m.group(1)).strip()
            out[parts[0]] = (parts[1].strip(), pub)
    return out


def exe_from_command(cmd):
    if not cmd:
        return ""
    cmd = os.path.expandvars(cmd.strip())
    m = re.match(r'^"([^"]+)"', cmd)
    if m:
        return m.group(1)
    m = re.match(r"^((?:[a-zA-Z]:\\|\\\\).*?\.(?:exe|bat|cmd|ps1|vbs|jar|com|scr|js|dll))", cmd, re.I)
    if m:
        return m.group(1)
    return cmd.split(" ")[0]


def startup_items():
    """Everything that starts by itself: Run keys, Startup folders, tasks, services, WMI."""
    items = []
    if not IS_WIN:
        return items
    # Run keys
    for hive, hname in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
        for sub in (r"Software\Microsoft\Windows\CurrentVersion\Run",
                    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"):
            try:
                k = winreg.OpenKey(hive, sub)
            except OSError:
                continue
            i = 0
            while True:
                try:
                    vname, vdata, _ = winreg.EnumValue(k, i)
                except OSError:
                    break
                i += 1
                items.append({"type": "Startup (registry)", "name": vname, "cmd": str(vdata),
                              "data": {"hive": hname, "sub": sub, "value": vname}, "action": "run"})
            winreg.CloseKey(k)
    # Startup folders
    for base in (os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup"),
                 os.path.join(os.environ.get("ProgramData", ""), r"Microsoft\Windows\Start Menu\Programs\StartUp")):
        if base and os.path.isdir(base):
            for f in os.listdir(base):
                if f.lower() == "desktop.ini" or f.lower().endswith(".disabled"):
                    continue
                full = os.path.join(base, f)
                items.append({"type": "Startup (folder)", "name": f, "cmd": full,
                              "data": {"path": full}, "action": "folder"})
    # Scheduled tasks
    txt = ps("$ErrorActionPreference='SilentlyContinue'; Get-ScheduledTask | ForEach-Object { "
             "$n=$_.TaskPath+$_.TaskName; $st=$_.State; foreach($a in $_.Actions){ "
             "$n + '|' + $st + '|' + $a.Execute + ' ' + $a.Arguments } }", timeout=60)
    for line in txt.splitlines():
        parts = line.strip().split("|", 2)
        if len(parts) == 3 and parts[2].strip():
            if parts[1].strip().lower() == "disabled":
                continue
            items.append({"type": "Scheduled task", "name": parts[0], "cmd": parts[2].strip(),
                          "data": {"task": parts[0]}, "action": "task"})
    # Services
    try:
        for s in psutil.win_service_iter():
            try:
                info = s.as_dict()
            except Exception:
                continue
            if info.get("start_type") not in ("automatic", "manual"):
                continue
            items.append({"type": "Windows service", "name": info.get("display_name") or info["name"],
                          "cmd": info.get("binpath") or "", "data": {"service": info["name"]},
                          "action": "service"})
    except Exception:
        pass
    # WMI persistence
    txt = ps("$ErrorActionPreference='SilentlyContinue'; Get-CimInstance -Namespace root\\subscription "
             "-ClassName __EventConsumer | ForEach-Object { $_.CimClass.CimClassName + '|' + $_.Name + '|' + "
             "$_.CommandLineTemplate + $_.ScriptText }", timeout=30)
    for line in txt.splitlines():
        parts = line.strip().split("|", 2)
        if len(parts) == 3 and parts[1] and "SCM Event Log Consumer" not in parts[1]:
            items.append({"type": "Hidden WMI trigger", "name": parts[1], "cmd": parts[2] or parts[0],
                          "data": {}, "action": "wmi", "bonus": 60})
    return items


def defender_info():
    """Windows Defender history and exclusions (miners often hide behind exclusions)."""
    out = {"threats": [], "exclusions": []}
    if not IS_WIN:
        return out
    txt = ps("$ErrorActionPreference='SilentlyContinue'; $t=@{}; Get-MpThreat | ForEach-Object { "
             "$t[$_.ThreatID]=$_.ThreatName }; Get-MpThreatDetection | Select-Object -First 80 | "
             "ForEach-Object { [string]$_.InitialDetectionTime + '|' + $t[$_.ThreatID] + '|' + "
             "(($_.Resources) -join ';') }", timeout=45)
    for line in txt.splitlines():
        parts = line.strip().split("|", 2)
        if len(parts) == 3 and parts[1]:
            out["threats"].append({"when": parts[0], "name": parts[1], "where": parts[2]})
    txt = ps("$ErrorActionPreference='SilentlyContinue'; $p=Get-MpPreference; "
             "foreach($x in $p.ExclusionPath){'path|'+$x}; foreach($x in $p.ExclusionProcess){'process|'+$x}; "
             "foreach($x in $p.ExclusionExtension){'ext|'+$x}", timeout=30)
    for line in txt.splitlines():
        parts = line.strip().split("|", 1)
        if len(parts) == 2 and parts[1] and not parts[1].startswith("N/A"):
            out["exclusions"].append((parts[0], parts[1]))
    return out


# --------------------------------------------------------------------------- #
#  The scan
# --------------------------------------------------------------------------- #
def scan(mode, progress, ignore):
    t0 = time.time()
    ignore = {i.lower() for i in ignore}
    own = {os.getpid()}
    intervals, dt = (4, 5.0) if mode == "deep" else (3, 2.0)

    progress(0.03, "Listing everything that is running…")
    plist, cannot = [], 0
    for p in psutil.process_iter(["pid", "name", "ppid"]):
        try:
            pid = p.info["pid"]
            if pid in own or p.info.get("ppid") in own or pid == 0:
                continue
            if (p.info.get("name") or "").lower() == "system idle process":
                continue
            plist.append(p)
        except Exception:
            continue

    pool = ThreadPoolExecutor(max_workers=6)
    f_win = pool.submit(visible_window_pids)
    f_gpu = pool.submit(gpu_usage, intervals, int(dt))
    f_dns = pool.submit(dns_pool_hits)
    f_start = pool.submit(startup_items)
    f_def = pool.submit(defender_info)

    ncpu = psutil.cpu_count() or 1
    for p in plist:
        try:
            p.cpu_percent(None)
        except Exception:
            pass
    samples = collections.defaultdict(list)
    for i in range(intervals):
        progress(0.08 + 0.42 * i / intervals,
                 f"Watching what uses your CPU and graphics card… ({i + 1}/{intervals})")
        time.sleep(dt)
        for p in plist:
            try:
                samples[p.pid].append(p.cpu_percent(None) / ncpu)
            except Exception:
                samples[p.pid].append(0.0)

    progress(0.52, "Checking network connections…")
    conns = collections.defaultdict(list)
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.pid and c.raddr and c.status == "ESTABLISHED":
                conns[c.pid].append((c.raddr.ip, c.raddr.port))
    except Exception:
        for p in plist:
            try:
                for c in (getattr(p, "net_connections", None) or p.connections)(kind="inet"):
                    if c.raddr and c.status == "ESTABLISHED":
                        conns[p.pid].append((c.raddr.ip, c.raddr.port))
            except Exception:
                pass
    try:
        win_pids = f_win.result(timeout=20)
    except Exception:
        win_pids = set()
    try:
        pool_ips, pool_names = f_dns.result(timeout=40)
    except Exception:
        pool_ips, pool_names = {}, []

    progress(0.58, "Reading each program's details…")
    groups = {}
    for p in plist:
        try:
            with p.oneshot():
                name = p.name() or ""
                try:
                    exe = p.exe() or ""
                except (psutil.AccessDenied, OSError):
                    exe = ""
                    cannot += 1
                try:
                    cmd = " ".join(p.cmdline())
                except (psutil.AccessDenied, OSError):
                    cmd = ""
        except Exception:
            continue
        key = (exe or name).lower()
        g = groups.setdefault(key, {"name": name, "exe": exe, "pids": [], "cmds": [], "conns": [],
                                    "vec": [0.0] * intervals, "has_window": False})
        g["pids"].append(p.pid)
        if cmd and cmd not in g["cmds"] and len(g["cmds"]) < 8:
            g["cmds"].append(cmd)
        g["conns"].extend(conns.get(p.pid, []))
        for i, v in enumerate(samples.get(p.pid, [])):
            if i < intervals:
                g["vec"][i] += v
        if p.pid in win_pids:
            g["has_window"] = True

    progress(0.66, "Waiting for graphics-card readings…")
    try:
        gpu = f_gpu.result(timeout=intervals * dt + 45)
    except Exception:
        gpu = {}
    for g in groups.values():
        tot = comp = 0.0
        for pid in g["pids"]:
            a, b = gpu.get(pid, (0, 0))
            tot += a
            comp += b
        g["gpu"], g["gpu_compute"] = min(tot, 100.0), min(comp, 100.0)
        g["cpu_min"] = min(g["vec"]) if g["vec"] else 0.0
        g["cpu_avg"] = sum(g["vec"]) / len(g["vec"]) if g["vec"] else 0.0
        if not IS_WIN:
            g["has_window"] = True

    progress(0.72, "Judging each program…")
    first = {k: evaluate(g, None, pool_ips) for k, g in groups.items()}
    cand = [g["exe"] for k, g in groups.items()
            if g["exe"] and (first[k][0] >= 10 or g["cpu_min"] >= 12 or g["gpu"] >= 25)]
    progress(0.78, "Checking digital signatures…")
    sigs = get_signatures(cand)

    procs, findings = [], []
    for k, g in groups.items():
        sig = sigs.get(g["exe"])
        score, reasons, strong = evaluate(g, sig, pool_ips)
        ignored = bool(g["exe"]) and g["exe"].lower() in ignore
        if ignored:
            score = 0
        item = {"kind": "process", "title": g["name"] or os.path.basename(g["exe"]), "path": g["exe"],
                "pids": g["pids"], "count": len(g["pids"]), "score": score,
                "reasons": [(p, t) for p, t, _ in reasons.items], "cmd": (g["cmds"] or [""])[0],
                "cpu": g["cpu_avg"], "gpu": g["gpu"], "has_window": g["has_window"],
                "sig": sig, "ignored": ignored}
        procs.append(item)
        if score >= 20:
            findings.append(item)

    progress(0.86, "Checking what starts with Windows…")
    try:
        raw_start = f_start.result(timeout=90)
    except Exception:
        raw_start = []
    start_sigs = get_signatures([exe_from_command(s["cmd"]) for s in raw_start])
    startup = []
    for s in raw_start:
        r = Reasons()
        analyze_text(s["cmd"], r, "its start-up command")
        exe = exe_from_command(s["cmd"])
        if exe:
            name_points(os.path.basename(exe), exe, r)
            location_points(exe, r)
            sg = start_sigs.get(exe)
            if sg and sg[0] not in ("Valid", "") and sg[0] != "NotSigned":
                r.add(20, f"Its digital signature is broken or fake ({sg[0]}).", True)
        if s.get("bonus"):
            r.add(s["bonus"], "Hidden WMI triggers are an advanced way for malware to survive restarts.", False)
        score = r.score
        if exe and exe.lower() in ignore:
            score = 0
        startup.append({"kind": "startup", "stype": s["type"], "title": s["name"], "path": exe,
                        "cmd": s["cmd"], "score": score, "reasons": [(p, t) for p, t, _ in r.items],
                        "action": s["action"], "data": s["data"], "pids": []})
    for s in startup:
        if s["score"] >= 20:
            findings.append(s)

    progress(0.94, "Reading Windows Defender history…")
    try:
        d = f_def.result(timeout=60)
    except Exception:
        d = {"threats": [], "exclusions": []}
    pool.shutdown(wait=False)
    for t in d["threats"]:
        if re.search(r"miner|coin|xmrig|crypto|bitcoin|monero|nicehash|pua", t["name"], re.I):
            findings.append({"kind": "defender", "title": f"Windows Defender caught: {t['name']}",
                             "path": "", "cmd": t["where"], "score": 60, "pids": [],
                             "reasons": [(60, f"Windows Defender flagged this on {t['when']}. "
                                              "If you did not install it yourself, a miner may have been on your PC. "
                                              "Make sure it was removed (Windows Security > Protection history)."),
                                         (0, f"Where: {t['where']}")]})
    for kind, val in d["exclusions"]:
        v = val.lower()
        sus = kind == "process" or any(x in v for x in ("\\temp", "\\appdata", "\\programdata", "\\users\\public",
                                                         "\\downloads")) or v in ("c:\\", "c:\\users", "c:")
        if sus:
            findings.append({"kind": "defender", "title": f"Defender is told to ignore: {val}", "path": "",
                             "cmd": val, "score": 30, "pids": [],
                             "reasons": [(30, "Windows Defender has an exclusion here, so it will not scan it. "
                                              "Miners often add themselves to this list. If you did not add it "
                                              "(or a program you trust did), remove it in Windows Security > "
                                              "Virus & threat protection > Manage settings > Exclusions.")]})
    if pool_names:
        findings.append({"kind": "dns", "title": "Your PC recently looked up a mining pool",
                         "path": "", "cmd": ", ".join(pool_names[:6]), "score": 55, "pids": [],
                         "reasons": [(55, "Something on this PC (a program, or a website you visited) recently looked up: "
                                          + ", ".join(pool_names[:8]) + ". Miners must do this to get work."),
                                     (0, "If no mining program shows up above, check browser tabs and extensions "
                                         "and run a full Windows Defender scan.")]})

    findings.sort(key=lambda f: -f["score"])
    progress(1.0, "Done")
    return {"findings": findings, "procs": sorted(procs, key=lambda x: -x["cpu"]), "startup": startup,
            "cannot": cannot, "admin": is_admin(), "seconds": time.time() - t0, "mode": mode,
            "when": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), "dns": pool_names}


def demo_result():
    """Made-up data for screenshots (run with --demo). Nothing here is real."""
    XMR = "4" + "8" + "A" * 93
    recs = [
        dict(name="xmrig.exe", exe=r"C:\Users\Demo\AppData\Local\Temp\xmrig.exe", pids=[4120],
             cmds=["xmrig.exe -o stratum+tcp://pool.supportxmr.com:3333 -u " + XMR + " --donate-level 1"],
             cpu_min=71, cpu_avg=74, has_window=False),
        dict(name="svchost.exe", exe=r"C:\Users\Demo\AppData\Roaming\svchost.exe", pids=[5532],
             cmds=["svchost.exe"], cpu_min=33, cpu_avg=36, has_window=False),
        dict(name="updater.exe", exe=r"C:\Users\Public\updater.exe", pids=[6288], cmds=["updater.exe"],
             cpu_min=4, cpu_avg=5, gpu=96, gpu_compute=92, has_window=False),
        dict(name="chrome.exe", exe=r"C:\Program Files\Google\Chrome\Application\chrome.exe", pids=[1, 2, 3],
             cmds=["chrome.exe"], cpu_min=14, cpu_avg=16, has_window=True, sig=("Valid", "Google LLC")),
        dict(name="Discord.exe", exe=r"C:\Users\Demo\AppData\Local\Discord\app\Discord.exe", pids=[7, 8],
             cmds=["Discord.exe"], cpu_min=2, cpu_avg=3, has_window=True, sig=("Valid", "Discord Inc.")),
        dict(name="explorer.exe", exe=r"C:\Windows\explorer.exe", pids=[900], cmds=["explorer.exe"],
             cpu_min=1, cpu_avg=1, has_window=True),
        dict(name="Code.exe", exe=r"C:\Users\Demo\AppData\Local\Programs\Microsoft VS Code\Code.exe",
             pids=[11, 12, 13], cmds=["Code.exe"], cpu_min=3, cpu_avg=4, has_window=True,
             sig=("Valid", "Microsoft Corporation")),
    ]
    procs, findings = [], []
    for g in recs:
        sig = g.pop("sig", None)
        score, r, _ = evaluate(g, sig, None)
        it = {"kind": "process", "title": g["name"], "path": g["exe"], "pids": g["pids"], "count": len(g["pids"]),
              "score": score, "reasons": [(p, t) for p, t, _ in r.items], "cmd": g["cmds"][0],
              "cpu": g["cpu_avg"], "gpu": g.get("gpu", 0.0), "has_window": g["has_window"], "sig": sig,
              "ignored": False}
        procs.append(it)
        if score >= 20:
            findings.append(it)
    r = Reasons()
    cmd = "powershell.exe -w hidden -enc " + "JABjAGwAaQBlAG4AdAA9AE4AZQB3AC0ATwBiAGoAZQBjAHQA"
    analyze_text(cmd, r, "its start-up command")
    st = {"kind": "startup", "stype": "Scheduled task", "title": "\\WindowsUpdateHelper", "path": "", "cmd": cmd,
          "score": r.score, "reasons": [(p, t) for p, t, _ in r.items], "action": "task",
          "data": {"task": "\\WindowsUpdateHelper"}, "pids": []}
    findings.append(st)
    findings.append({"kind": "defender", "title": r"Defender is told to ignore: C:\Users\Demo\AppData\Local\Temp",
                     "path": "", "cmd": "", "score": 30, "pids": [],
                     "reasons": [(30, "Windows Defender has an exclusion here, so it will not scan it. Miners often "
                                      "add themselves to this list.")]})
    findings.sort(key=lambda f: -f["score"])
    return {"findings": findings, "procs": sorted(procs, key=lambda x: -x["cpu"]), "startup": [st],
            "cannot": 0, "admin": False, "seconds": 7, "mode": "quick", "when": "demo", "dns": []}


# --------------------------------------------------------------------------- #
#  UI
# --------------------------------------------------------------------------- #
THEMES = {
    "dark": dict(bg="#0e1320", card="#161e30", card2="#1d2740", fg="#e9eef8", mute="#8e9bb8",
                 accent="#4da3ff", accent_fg="#07111f", green="#2fd08f", amber="#ffb020", red="#ff5a67",
                 yellow="#f1d34a", line="#2a3652", sel="#27355a", btn="#25314f"),
    "light": dict(bg="#eef2f9", card="#ffffff", card2="#e4eaf5", fg="#14203a", mute="#5d6b88",
                  accent="#1f78e0", accent_fg="#ffffff", green="#14a56b", amber="#e08c00", red="#e0394a",
                  yellow="#b89a00", line="#cfd8ea", sel="#d5e4fb", btn="#d9e2f3"),
}


def main():
    import tkinter as tk
    from tkinter import ttk, messagebox, filedialog, font as tkfont

    class Btn(tk.Label):
        def __init__(self, master, text, cmd, bg, fg, hover=None, size=10, bold=True, padx=16, pady=8):
            super().__init__(master, text=text, bg=bg, fg=fg, cursor="hand2", padx=padx, pady=pady,
                             font=("Segoe UI", size, "bold" if bold else "normal"))
            self._bg, self._hover, self._cmd = bg, hover or bg, cmd
            self.bind("<Enter>", lambda e: self.config(bg=self._hover))
            self.bind("<Leave>", lambda e: self.config(bg=self._bg))
            self.bind("<Button-1>", lambda e: self._cmd() if self._cmd else None)

    class App:
        def __init__(self, root):
            self.root = root
            self.cfg = load_cfg()
            self.result = None
            self.q = queue.Queue()
            self.scanning = False
            self.items = {}
            self.known_bad = set()
            self.watch_job = None
            if os.environ.get("MH_TEST_THEME"):
                self.cfg["theme"] = os.environ["MH_TEST_THEME"]
            root.title(f"{APP} {VERSION}")
            root.geometry("1040x780")
            root.minsize(900, 720)
            self.build()
            self.poll()

        # ---------------------------------------------------------------- build
        @property
        def t(self):
            return THEMES.get(self.cfg.get("theme"), THEMES["dark"])

        def build(self, select=None):
            for w in self.root.winfo_children():
                w.destroy()
            t = self.t
            self.root.configure(bg=t["bg"])
            st = ttk.Style()
            try:
                st.theme_use("clam")
            except Exception:
                pass
            st.configure("Treeview", background=t["card"], fieldbackground=t["card"], foreground=t["fg"],
                         rowheight=32, borderwidth=0, font=("Segoe UI", 10), bordercolor=t["card"],
                         lightcolor=t["card"], darkcolor=t["card"])
            st.map("Treeview", background=[("selected", t["sel"])], foreground=[("selected", t["fg"])])
            st.configure("Treeview.Heading", background=t["card2"], foreground=t["mute"], relief="flat",
                         font=("Segoe UI", 9, "bold"), borderwidth=0, padding=6)
            st.map("Treeview.Heading", background=[("active", t["card2"])])
            st.configure("TNotebook", background=t["bg"], borderwidth=0, tabmargins=[0, 0, 0, 0],
                         bordercolor=t["bg"], lightcolor=t["bg"], darkcolor=t["bg"])
            st.configure("TNotebook.Tab", background=t["bg"], foreground=t["mute"], padding=[18, 9],
                         font=("Segoe UI", 10, "bold"), borderwidth=0, bordercolor=t["bg"],
                         lightcolor=t["bg"], darkcolor=t["bg"], focuscolor=t["bg"])
            st.map("TNotebook.Tab", background=[("selected", t["card"]), ("active", t["card2"])],
                   foreground=[("selected", t["fg"])], lightcolor=[("selected", t["card"])],
                   darkcolor=[("selected", t["card"])], bordercolor=[("selected", t["card"])])
            st.configure("Horizontal.TProgressbar", troughcolor=t["card2"], background=t["accent"],
                         borderwidth=0, lightcolor=t["accent"], darkcolor=t["accent"], bordercolor=t["card"])
            st.configure("Vertical.TScrollbar", background=t["card2"], troughcolor=t["card"], borderwidth=0,
                         arrowcolor=t["mute"], bordercolor=t["card"], lightcolor=t["card2"], darkcolor=t["card2"])
            st.map("Vertical.TScrollbar", background=[("active", t["sel"])])

            # top bar
            top = tk.Frame(self.root, bg=t["bg"])
            top.pack(fill="x", padx=22, pady=(16, 6))
            tk.Label(top, text="⛏  Miner Hunter", bg=t["bg"], fg=t["fg"],
                     font=("Segoe UI", 17, "bold")).pack(side="left")
            right = tk.Frame(top, bg=t["bg"])
            right.pack(side="right")
            Btn(right, "ⓘ  About", self.about, t["btn"], t["fg"], t["sel"], 9, pady=6).pack(side="right", padx=(8, 0))
            Btn(right, "☀ Light" if self.cfg["theme"] == "dark" else "🌙 Dark", self.toggle_theme,
                t["btn"], t["fg"], t["sel"], 9, pady=6).pack(side="right", padx=(8, 0))
            Btn(right, "☕  Support", self.donate, "#ff5e5b", "#ffffff", "#ff7a77", 9,
                pady=6).pack(side="right", padx=(8, 0))

            # status card
            card = tk.Frame(self.root, bg=t["card"])
            card.pack(fill="x", padx=22, pady=(6, 8))
            self.icon = tk.Canvas(card, width=96, height=96, bg=t["card"], highlightthickness=0)
            self.icon.pack(side="left", padx=(22, 16), pady=18)
            mid = tk.Frame(card, bg=t["card"])
            mid.pack(side="left", fill="both", expand=True, pady=14)
            self.h1 = tk.Label(mid, text="", bg=t["card"], fg=t["fg"], font=("Segoe UI", 19, "bold"), anchor="w")
            self.h1.pack(fill="x")
            self.h2 = tk.Label(mid, text="", bg=t["card"], fg=t["mute"], font=("Segoe UI", 10), anchor="w",
                               justify="left", wraplength=560)
            self.h2.pack(fill="x", pady=(2, 0))
            self.prog_text = tk.Label(mid, text="", bg=t["card"], fg=t["accent"], font=("Segoe UI", 9), anchor="w")
            self.prog = ttk.Progressbar(mid, maximum=100, style="Horizontal.TProgressbar")
            ctl = tk.Frame(card, bg=t["card"])
            ctl.pack(side="right", padx=22)
            self.scan_btn = Btn(ctl, "Scan my PC", self.start_scan, t["accent"], t["accent_fg"], t["accent"],
                                14, padx=34, pady=14)
            self.scan_btn.pack()
            seg = tk.Frame(ctl, bg=t["card"])
            seg.pack(pady=(10, 0))
            self.mode = tk.StringVar(value=self.cfg.get("mode", "quick"))
            self.seg_btns = {}
            for val, txt in (("quick", "Quick · 8 s"), ("deep", "Deep · 25 s")):
                b = Btn(seg, txt, lambda v=val: self.set_mode(v), t["card2"], t["mute"], t["sel"], 9,
                        bold=False, padx=12, pady=5)
                b.pack(side="left", padx=1)
                self.seg_btns[val] = b
            self.set_mode(self.mode.get(), save=False)
            self.watch = tk.BooleanVar(value=bool(self.cfg.get("watch")))
            tk.Checkbutton(ctl, text="Watch mode: re-scan automatically", variable=self.watch, bg=t["card"],
                           fg=t["mute"], selectcolor=t["card2"], activebackground=t["card"],
                           activeforeground=t["fg"], font=("Segoe UI", 8), command=self.toggle_watch,
                           bd=0, highlightthickness=0).pack(pady=(8, 0))

            # tabs
            self.nb = ttk.Notebook(self.root, height=280)
            self.nb.pack(fill="both", expand=True, padx=22, pady=(0, 6))
            self.tab_find = tk.Frame(self.nb, bg=t["card"])
            self.tab_start = tk.Frame(self.nb, bg=t["card"])
            self.tab_all = tk.Frame(self.nb, bg=t["card"])
            self.nb.add(self.tab_find, text="  Findings  ")
            self.nb.add(self.tab_start, text="  Starts with Windows  ")
            self.tab_tips = tk.Frame(self.nb, bg=t["card"])
            self.tab_set = tk.Frame(self.nb, bg=t["card"])
            self.nb.add(self.tab_all, text="  Everything running  ")
            self.nb.add(self.tab_tips, text="  Tips & warnings  ")
            self.nb.add(self.tab_set, text="  Settings  ")

            self.tree_find = self.make_tree(self.tab_find, ("risk", "name", "cpu", "gpu", "why"),
                                            ("Risk", "Program / item", "CPU", "GPU", "Why it was flagged"),
                                            (120, 230, 60, 60, 480), "find")
            self.tree_start = self.make_tree(self.tab_start, ("risk", "type", "name", "cmd"),
                                             ("Risk", "Type", "Name", "What it runs"), (110, 150, 230, 400),
                                             "start", with_filter=True)
            self.tree_all = self.make_tree(self.tab_all, ("risk", "name", "n", "cpu", "gpu", "win", "path"),
                                           ("Risk", "Program", "Copies", "CPU", "GPU", "Window", "Where it lives"),
                                           (110, 190, 60, 60, 60, 70, 420), "all", sortable=True)

            self.empty = tk.Label(self.tab_find, text="", bg=t["card"], fg=t["mute"], font=("Segoe UI", 11),
                                  justify="center")

            # details
            det = tk.Frame(self.root, bg=t["card"])
            det.pack(fill="x", padx=22, pady=(0, 14))
            self.det = det
            self.detail = tk.Text(det, height=9, bg=t["card"], fg=t["fg"], relief="flat", wrap="word",
                                  font=("Segoe UI", 10), padx=16, pady=10, bd=0, highlightthickness=0,
                                  cursor="arrow")
            self.detail.pack(fill="x")
            self.detail.tag_configure("h", font=("Segoe UI", 12, "bold"))
            self.detail.tag_configure("mute", foreground=t["mute"])
            self.detail.tag_configure("bad", foreground=t["red"])
            self.detail.tag_configure("ok", foreground=t["green"])
            self.detail.tag_configure("warn", foreground=t["amber"])
            self.actions = tk.Frame(det, bg=t["card"])
            self.actions.pack(fill="x", padx=14, pady=(0, 12))
            self.show_detail(None)
            self.build_tips(self.tab_tips)
            self.build_settings(self.tab_set)
            self.nb.bind("<<NotebookTabChanged>>", self.on_tab)

            if self.result:
                self.render(self.result)
            else:
                self.set_status("idle")
            tabs = [self.tab_find, self.tab_start, self.tab_all, self.tab_tips, self.tab_set]
            if select is None and os.environ.get("MH_TEST_TAB"):
                select = int(os.environ["MH_TEST_TAB"])
            if select:
                self.nb.select(tabs[select])

        def make_tree(self, parent, cols, heads, widths, which, with_filter=False, sortable=False):
            t = self.t
            top = tk.Frame(parent, bg=t["card"])
            top.pack(fill="both", expand=True)
            if with_filter:
                bar = tk.Frame(top, bg=t["card"])
                bar.pack(fill="x", padx=12, pady=(8, 2))
                self.show_all_start = tk.BooleanVar(value=False)
                tk.Checkbutton(bar, text="Show everything that starts with Windows (not just risky items)",
                               variable=self.show_all_start, bg=t["card"], fg=t["mute"], selectcolor=t["card2"],
                               activebackground=t["card"], activeforeground=t["fg"], bd=0,
                               highlightthickness=0, command=self.render_startup).pack(side="left")
            tv = ttk.Treeview(top, columns=cols, show="headings", selectmode="browse", height=7)
            for c, h, w in zip(cols, heads, widths):
                tv.heading(c, text=h, anchor="center" if c in ("cpu", "gpu", "n", "win") else "w",
                           command=(lambda c=c, tv=tv: self.sort(tv, c)) if sortable else "")
                tv.column(c, width=w, anchor="w" if c not in ("cpu", "gpu", "n", "win") else "center",
                          stretch=(c in ("why", "path", "cmd")))
            sb = ttk.Scrollbar(top, orient="vertical", command=tv.yview)
            tv.configure(yscrollcommand=sb.set)
            sb.pack(side="right", fill="y")
            tv.pack(fill="both", expand=True)
            for tag, col in (("l3", t["red"]), ("l2", t["amber"]), ("l1", t["yellow"]), ("l0", t["fg"]),
                             ("ign", t["mute"])):
                tv.tag_configure(tag, foreground=col)
            tv.bind("<<TreeviewSelect>>", lambda e, tv=tv: self.on_select(tv))
            return tv

        # ---------------------------------------------------------------- status
        def set_status(self, state, h1=None, h2=None):
            t = self.t
            cfg = {"idle": (t["mute"], "⛏", "Ready when you are",
                            "Press Scan to check your PC for hidden crypto miners. It only looks, it never changes anything."),
                   "scan": (t["accent"], "…", "Scanning your PC", "Please keep using your PC normally."),
                   "ok": (t["green"], "✓", "All clear", ""),
                   "low": (t["yellow"], "i", "Nothing alarming", ""),
                   "warn": (t["amber"], "!", "Something looks suspicious", ""),
                   "bad": (t["red"], "✕", "Likely crypto miner found", "")}[state]
            col, sym, a, b = cfg
            c = self.icon
            c.delete("all")
            c.create_oval(6, 6, 90, 90, fill=col, outline="")
            c.create_text(48, 49, text=sym, fill="#ffffff" if self.cfg["theme"] == "dark" or state != "low" else "#ffffff",
                          font=("Segoe UI", 38, "bold"))
            self.h1.config(text=h1 or a, fg=col if state not in ("idle", "scan") else t["fg"])
            self.h2.config(text=h2 if h2 is not None else b)

        def set_mode(self, val, save=True):
            self.mode.set(val)
            t = self.t
            for k, b in self.seg_btns.items():
                on = (k == val)
                b._bg = t["accent"] if on else t["card2"]
                b._hover = t["accent"] if on else t["sel"]
                b.config(bg=b._bg, fg=t["accent_fg"] if on else t["mute"],
                         font=("Segoe UI", 9, "bold" if on else "normal"))
            if save:
                self.cfg["mode"] = val
                save_cfg(self.cfg)

        def cur_tab(self):
            try:
                return self.nb.index(self.nb.select())
            except Exception:
                return 0

        def set_theme(self, val):
            self.cfg["theme"] = val
            save_cfg(self.cfg)
            keep = self.cur_tab()
            self.root.after(20, lambda: self.build(select=keep))

        def toggle_theme(self):
            self.set_theme("light" if self.cfg["theme"] == "dark" else "dark")

        def on_tab(self, e=None):
            idx = self.cur_tab()
            if idx >= 3:
                self.det.pack_forget()
            else:
                if not self.det.winfo_ismapped():
                    self.det.pack(fill="x", padx=22, pady=(0, 14))
                self.show_detail(None)

        def donate(self):
            webbrowser.open(KOFI_URL)

        # ---------------------------------------------------------------- scanning
        def start_scan(self):
            if self.scanning:
                return
            global SENS_K
            SENS_K = SENS_MAP.get(self.cfg.get("sens", "normal"), 1.0)
            self.scanning = True
            self.set_status("scan")
            self.prog_text.pack(fill="x", pady=(8, 0))
            self.prog.pack(fill="x", pady=(2, 0))
            self.prog["value"] = 0
            mode = self.mode.get()

            def work():
                try:
                    res = scan(mode, lambda f, s: self.q.put(("p", f, s)), self.cfg.get("ignore", []))
                    self.q.put(("done", res))
                except Exception:
                    self.q.put(("err", traceback.format_exc()))
            threading.Thread(target=work, daemon=True).start()

        def poll(self):
            try:
                while True:
                    m = self.q.get_nowait()
                    if m[0] == "p":
                        try:
                            self.prog["value"] = m[1] * 100
                            self.prog_text.config(text=m[2])
                        except Exception:
                            pass
                    elif m[0] == "done":
                        self.scanning = False
                        try:
                            self.prog.pack_forget()
                            self.prog_text.pack_forget()
                        except Exception:
                            pass
                        self.result = m[1]
                        self.render(m[1])
                        self.after_scan(m[1])
                    elif m[0] == "err":
                        self.scanning = False
                        try:
                            self.prog.pack_forget()
                            self.prog_text.pack_forget()
                        except Exception:
                            pass
                        self.set_status("idle", "The scan hit a problem", "Try again.")
                        self.show_text([("Something went wrong\n", "h"), (m[1][-900:], "mute")])
            except queue.Empty:
                pass
            self.root.after(120, self.poll)

        def after_scan(self, res):
            bad = {(f["kind"], f["title"], f.get("path", "")) for f in res["findings"] if f["score"] >= 45}
            new = bad - self.known_bad
            if self.known_bad is not None and new and self.watch.get() and getattr(self, "_watch_run", False):
                try:
                    self.root.deiconify(); self.root.lift(); self.root.bell()
                    self.root.title(f"(!) {APP} - new finding")
                except Exception:
                    pass
            self.known_bad |= bad
            self._watch_run = False

        def watch_ms(self):
            return int(self.cfg.get("watch_min", 5)) * 60000

        def toggle_watch(self):
            self.cfg["watch"] = bool(self.watch.get())
            save_cfg(self.cfg)
            if self.watch_job:
                self.root.after_cancel(self.watch_job)
                self.watch_job = None
            if self.watch.get():
                self.watch_job = self.root.after(self.watch_ms(), self.watch_tick)

        def watch_tick(self):
            self.watch_job = None
            if not self.watch.get():
                return
            if not self.scanning:
                self._watch_run = True
                self.mode.set("quick")
                self.start_scan()
            self.watch_job = self.root.after(self.watch_ms(), self.watch_tick)

        # ---------------------------------------------------------------- render
        def render(self, res):
            f = res["findings"]
            worst = max([x["score"] for x in f], default=0)
            lvl = risk_level(worst)
            n_proc, n_start = len(res["procs"]), len(res["startup"])
            n_bad = len([x for x in f if x["score"] >= 45])
            n_look = len([x for x in f if 20 <= x["score"] < 45])
            note = ""
            if res["cannot"] and not res["admin"]:
                note = (f"\n{res['cannot']} protected Windows programs could not be inspected "
                        "from a normal account.")
            base = f"Checked {n_proc} programs and {n_start} start-up items in {res['seconds']:.0f} s."
            if lvl == 0:
                self.set_status("ok", None, "No crypto miners or miner-like behaviour found. " + base + note)
            elif lvl == 1:
                self.set_status("low", None, f"{n_look} item(s) worth a quick look, but nothing that looks like a miner. "
                                + base + note)
            elif lvl == 2:
                self.set_status("warn", None, f"{n_bad} item(s) show signs of mining or hiding. Select one below to see "
                                "why. " + base + note)
            else:
                self.set_status("bad", None, "Select the red item below to see why, then stop it. " + base + note)
            self.fill_findings(f)
            self.render_startup()
            self.fill_all(res["procs"])
            self.nb.select(self.tab_find)
            try:
                self.root.title(f"{APP} {VERSION}")
            except Exception:
                pass

        def tag_for(self, item):
            if item.get("ignored"):
                return "ign"
            return "l%d" % risk_level(item["score"])

        def short_why(self, item):
            rs = [(p, t) for p, t in item["reasons"] if p > 0]
            if not rs:
                return ""
            rs.sort(key=lambda x: -x[0])
            return rs[0][1]

        def fill_findings(self, findings):
            tv = self.tree_find
            tv.delete(*tv.get_children())
            self.items = {k: v for k, v in self.items.items() if not k.startswith("f")}
            if not findings:
                self.empty.config(text="✓  Nothing suspicious found.\nYou can also look at the other tabs to see everything "
                                       "that runs on your PC.")
                self.empty.place(relx=0.5, rely=0.45, anchor="center")
            else:
                self.empty.place_forget()
            for i, f in enumerate(findings):
                iid = f"f{i}"
                self.items[iid] = f
                name = f["title"] + (f"  ×{f['count']}" if f.get("count", 1) > 1 else "")
                if f["kind"] == "startup":
                    name = f"{f['title']}  ({f['stype']})"
                tv.insert("", "end", iid=iid, tags=(self.tag_for(f),),
                          values=(risk_label(f["score"]), name,
                                  f"{f['cpu']:.0f}%" if f["kind"] == "process" else "",
                                  f"{f['gpu']:.0f}%" if f["kind"] == "process" else "", self.short_why(f)))
            if findings:
                tv.selection_set("f0")

        def render_startup(self):
            if not self.result:
                return
            tv = self.tree_start
            tv.delete(*tv.get_children())
            self.items = {k: v for k, v in self.items.items() if not k.startswith("s")}
            rows = sorted(self.result["startup"], key=lambda s: -s["score"])
            if not self.show_all_start.get():
                rows = [s for s in rows if s["score"] >= 20]
            for i, s in enumerate(rows):
                iid = f"s{i}"
                self.items[iid] = s
                tv.insert("", "end", iid=iid, tags=(self.tag_for(s),),
                          values=(risk_label(s["score"]) if s["score"] >= 20 else "OK", s["stype"], s["title"],
                                  s["cmd"][:200]))
            if not rows:
                tv.insert("", "end", iid="s_none", values=("OK", "", "Nothing risky starts with Windows", ""))

        def fill_all(self, procs):
            tv = self.tree_all
            tv.delete(*tv.get_children())
            self.items = {k: v for k, v in self.items.items() if not k.startswith("a")}
            for i, p in enumerate(procs):
                iid = f"a{i}"
                self.items[iid] = p
                tv.insert("", "end", iid=iid, tags=(self.tag_for(p),),
                          values=(risk_label(p["score"]) if p["score"] >= 20 else "OK", p["title"], p["count"],
                                  f"{p['cpu']:.0f}%", f"{p['gpu']:.0f}%", "yes" if p["has_window"] else "no",
                                  p["path"]))

        def sort(self, tv, col):
            rows = [(tv.set(k, col), k) for k in tv.get_children("")]

            def keyf(x):
                v = x[0].replace("%", "")
                try:
                    return (0, -float(v))
                except ValueError:
                    return (1, v.lower())
            rows.sort(key=keyf)
            for i, (_, k) in enumerate(rows):
                tv.move(k, "", i)

        # ---------------------------------------------------------------- details & actions
        def on_select(self, tv):
            sel = tv.selection()
            self.show_detail(self.items.get(sel[0]) if sel else None)

        def show_text(self, parts):
            d = self.detail
            d.config(state="normal")
            d.delete("1.0", "end")
            for txt, tag in parts:
                d.insert("end", txt, tag)
            d.config(state="disabled")

        def show_detail(self, item):
            t = self.t
            for w in self.actions.winfo_children():
                w.destroy()
            if not item:
                self.show_text([("Select a row to see why it was flagged and what you can do.", "mute")])
                return
            score = item["score"]
            lab = risk_label(score)
            tag = "bad" if score >= 80 else "warn" if score >= 45 else "mute"
            parts = [(f"{item['title']}   ", "h"), (lab + "\n", tag)]
            if item.get("path"):
                parts.append((item["path"] + "\n", "mute"))
            elif item.get("cmd") and item["kind"] != "process":
                parts.append((item["cmd"][:260] + "\n", "mute"))
            for p, txt in sorted(item["reasons"], key=lambda x: -x[0]):
                bullet = "•  " if p > 0 else "○  "
                parts.append((bullet + txt + "\n", "ok" if p < 0 else ""))
            if item.get("sig") is None and item["kind"] == "process" and not item["reasons"]:
                parts.append(("Nothing unusual about this one.\n", "ok"))
            if score >= 80:
                parts.append(("\nWhat to do: stop it, then check “Starts with Windows” so it cannot come back, "
                              "and run a full Windows Defender scan.", "warn"))
            elif score >= 45:
                parts.append(("\nWhat to do: if you do not recognise it, check it on VirusTotal first. "
                              "If it is yours (a game, a render, a tool you installed), choose “This is safe”.", "warn"))
            self.show_text(parts)

            def add(text, cmd, kind="n"):
                bg, fg, hv = {"n": (t["btn"], t["fg"], t["sel"]), "danger": (t["red"], "#ffffff", t["red"]),
                              "good": (t["accent"], t["accent_fg"], t["accent"])}[kind]
                Btn(self.actions, text, cmd, bg, fg, hv, 9, pady=7).pack(side="left", padx=(0, 8))
            k = item["kind"]
            if k == "process":
                n = item.get("count", 1)
                add(f"⛔  Stop {'it' if n == 1 else 'all ' + str(n)}", lambda: self.stop(item), "danger")
                if item.get("path"):
                    add("📂  Open its folder", lambda: self.open_folder(item["path"]))
                    add("🔎  Check on VirusTotal", lambda: self.virustotal(item["path"]))
                    add("✔  This is safe", lambda: self.mark_safe(item))
            elif k == "startup":
                a = item.get("action")
                if a == "run":
                    add("🚫  Remove from startup", lambda: self.remove_startup(item), "danger")
                elif a == "folder":
                    add("🚫  Disable (rename)", lambda: self.remove_startup(item), "danger")
                elif a == "task":
                    add("🚫  Disable this task", lambda: self.remove_startup(item), "danger")
                elif a == "service":
                    add("🚫  Stop and disable service", lambda: self.remove_startup(item), "danger")
                elif a == "wmi":
                    add("ℹ  How to remove", lambda: messagebox.showinfo(
                        APP, "Hidden WMI triggers cannot be removed safely from here.\n\nRun a full Windows Defender "
                             "scan (Windows Security > Virus & threat protection > Scan options > Microsoft Defender "
                             "Offline scan), or use Microsoft's free 'Autoruns' tool."))
                if item.get("path"):
                    add("📂  Open its folder", lambda: self.open_folder(item["path"]))
                    add("🔎  Check on VirusTotal", lambda: self.virustotal(item["path"]))
                    add("✔  This is safe", lambda: self.mark_safe(item))
            elif k in ("defender", "dns"):
                add("🛡  Open Windows Security",
                    lambda: os.startfile("windowsdefender://threat") if IS_WIN else None, "good")
            add("📋  Copy details", lambda: self.copy_details(item))

        def copy_details(self, item):
            txt = f"{item['title']} [{risk_label(item['score'])} {item['score']}]\n"
            if item.get("path"):
                txt += item["path"] + "\n"
            if item.get("cmd"):
                txt += item["cmd"] + "\n"
            txt += "\n".join(("- " + t) for p, t in item["reasons"])
            self.root.clipboard_clear()
            self.root.clipboard_append(txt)

        def open_folder(self, path):
            try:
                if IS_WIN and os.path.exists(path):
                    subprocess.Popen(["explorer", "/select,", path])
                elif os.path.isdir(os.path.dirname(path)):
                    os.startfile(os.path.dirname(path)) if IS_WIN else None
                else:
                    messagebox.showinfo(APP, "That file no longer exists.")
            except Exception as e:
                messagebox.showerror(APP, str(e))

        def virustotal(self, path):
            try:
                h = hashlib.sha256()
                with open(path, "rb") as f:
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        h.update(chunk)
                webbrowser.open("https://www.virustotal.com/gui/file/" + h.hexdigest())
            except Exception as e:
                messagebox.showerror(APP, f"Could not read the file:\n{e}")

        def mark_safe(self, item):
            if not item.get("path"):
                return
            if not messagebox.askyesno(APP, f"Mark this as safe and stop flagging it?\n\n{item['path']}"):
                return
            self.cfg.setdefault("ignore", []).append(item["path"].lower())
            save_cfg(self.cfg)
            log_action("marked safe: " + item["path"])
            item["score"] = 0
            item["ignored"] = True
            self.render(self.result)

        def stop(self, item):
            path_l = lower_path(item.get("path"))
            if item["title"].lower() in SYSTEM_NAMES and path_l.startswith(("c:\\windows\\", "c:\\program files")):
                messagebox.showwarning(APP, "Windows needs this program to run. Stopping it could crash your PC, "
                                            "so Miner Hunter will not do it.")
                return
            n = len(item["pids"])
            if not messagebox.askyesno(APP, f"Stop {item['title']}" + (f" ({n} copies)" if n > 1 else "") +
                                       "?\n\nAnything unsaved in it will be lost. The file is NOT deleted."):
                return
            failed = 0
            for pid in item["pids"]:
                try:
                    p = psutil.Process(pid)
                    for c in p.children(recursive=True):
                        try:
                            c.kill()
                        except Exception:
                            pass
                    p.kill()
                except psutil.NoSuchProcess:
                    pass
                except Exception:
                    failed += 1
            log_action(f"stopped {item['title']} ({item.get('path')}) pids={item['pids']} failed={failed}")
            if failed:
                messagebox.showwarning(APP, "Windows would not let me stop it. It may be protected.")
            else:
                messagebox.showinfo(APP, "Stopped. Scanning again to make sure it does not come back.")
            self.start_scan()

        def remove_startup(self, item):
            a, d = item["action"], item["data"]
            if not messagebox.askyesno(APP, f"Stop “{item['title']}” from starting with Windows?\n\n"
                                            "The program file is not deleted. Details are saved to the "
                                            "actions log so you can undo it."):
                return
            try:
                if a == "run":
                    hive = winreg.HKEY_CURRENT_USER if d["hive"] == "HKCU" else winreg.HKEY_LOCAL_MACHINE
                    k = winreg.OpenKey(hive, d["sub"], 0, winreg.KEY_SET_VALUE)
                    winreg.DeleteValue(k, d["value"])
                    winreg.CloseKey(k)
                    log_action(f"removed Run value {d['hive']}\\{d['sub']}\\{d['value']} = {item['cmd']}")
                elif a == "folder":
                    os.rename(d["path"], d["path"] + ".disabled")
                    log_action(f"renamed startup file {d['path']} -> .disabled")
                elif a == "task":
                    rc, out = run_hidden(["schtasks", "/change", "/tn", d["task"], "/disable"])
                    run_hidden(["schtasks", "/end", "/tn", d["task"]])
                    log_action(f"disabled task {d['task']} ({item['cmd']}) rc={rc}")
                    if rc != 0:
                        raise RuntimeError(out.strip() or "Windows refused. It may be protected.")
                elif a == "service":
                    run_hidden(["sc", "stop", d["service"]])
                    rc, out = run_hidden(["sc", "config", d["service"], "start=", "disabled"])
                    log_action(f"disabled service {d['service']} ({item['cmd']}) rc={rc}")
                    if rc != 0:
                        raise RuntimeError(out.strip() or "Windows refused. It may be protected.")
                messagebox.showinfo(APP, "Done. It will no longer start with Windows.")
                self.start_scan()
            except Exception as e:
                messagebox.showerror(APP, f"That did not work:\n{e}")

        # ---------------------------------------------------------------- tips & warnings
        def build_tips(self, parent):
            t = self.t
            box = tk.Frame(parent, bg=t["card"])
            box.pack(fill="both", expand=True)
            sb = ttk.Scrollbar(box, orient="vertical")
            sb.pack(side="right", fill="y")
            tx = tk.Text(box, bg=t["card"], fg=t["fg"], relief="flat", wrap="word", bd=0, highlightthickness=0,
                         font=("Segoe UI", 10), padx=22, pady=14, cursor="arrow", yscrollcommand=sb.set,
                         spacing1=2, spacing3=3)
            sb.config(command=tx.yview)
            tx.pack(fill="both", expand=True)
            tx.tag_configure("h", font=("Segoe UI", 13, "bold"), spacing1=12, spacing3=4)
            tx.tag_configure("warn", foreground=t["amber"])
            tx.tag_configure("tip", foreground=t["green"])
            tx.tag_configure("b", font=("Segoe UI", 10, "bold"))
            tx.tag_configure("mute", foreground=t["mute"])
            tx.tag_configure("link", foreground=t["accent"], underline=True)

            def H(txt, tag=""):
                tx.insert("end", txt + "\n", ("h", tag) if tag else ("h",))

            def P(bold, rest, tag=""):
                tx.insert("end", "•  ", tag)
                tx.insert("end", bold, "b")
                tx.insert("end", rest + "\n")
            H("⚠  Warnings", "warn")
            P("A high score is a warning, not proof. ", "Games, video editors, local AI tools, compilers and "
              "stress tests can look exactly like a miner. Read the reason before you do anything.", "warn")
            P("Check before you stop something. ", "If you do not recognise a program, press “Check on VirusTotal” "
              "first. Stopping a program loses its unsaved work.", "warn")
            P("Do not stop core Windows programs. ", "Miner Hunter refuses to, because it could crash your PC.", "warn")
            P("A clean scan is not a guarantee. ", "It cannot see rootkits, miners that only run in short bursts, "
              "or which browser tab is mining. Keep Windows Defender on.", "warn")
            P("Beware of “miner remover” downloads. ", "Scammers advertise fake cleaners. Only use tools from "
              "sources you trust, and never type your crypto wallet or seed phrase anywhere. This tool never asks for it.", "warn")
            P("Removing a startup entry changes how your PC starts. ", "Every change is saved in the actions log "
              "(Settings > Open actions log) so you can undo it.", "warn")
            H("💡  Signs a miner might be running", "tip")
            P("Fans loud or the PC hot ", "when you are doing nothing.", "tip")
            P("Slow PC or low battery life ", "for no reason, or a GPU stuck near 100% on an idle desktop.", "tip")
            P("A program you never installed ", "using a lot of CPU, with no window.", "tip")
            H("💡  What to do if you find one", "tip")
            P("1. Stop it ", "(select it, press Stop). 2. Open “Starts with Windows” and disable how it starts. "
              "3. Run a full Windows Defender scan. 4. Update Windows and change your important passwords, "
              "because miners usually arrive with other malware.", "tip")
            H("💡  Tips", "tip")
            P("Scan when it is happening. ", "Run a Deep scan when the fans are loud, so a throttled miner shows up.", "tip")
            P("Use “This is safe” ", "for your own programs so they stop being flagged. Manage that list in Settings.", "tip")
            P("Watch mode ", "re-scans on a timer and pops the window up if something new turns suspicious.", "tip")
            P("Check your browser. ", "In Edge or Chrome press Shift+Esc to see which tab is using the CPU.", "tip")
            P("The #1 source of miners ", "is cracked games, game cheats and “free” pirated software. Only download "
              "from official sites.", "tip")
            P("Windows Task Manager ", "(Ctrl+Shift+Esc > Performance) shows your CPU and GPU use at a glance.", "tip")
            H("☕  Enjoying Miner Hunter?")
            tx.insert("end", "It is free. If it helped, you can support the next tools here:  ")
            tx.insert("end", "ko-fi.com/voltbench", "link")
            tx.tag_bind("link", "<Button-1>", lambda e: self.donate())
            tx.tag_bind("link", "<Enter>", lambda e: tx.config(cursor="hand2"))
            tx.tag_bind("link", "<Leave>", lambda e: tx.config(cursor="arrow"))
            tx.insert("end", "\n\n")
            tx.config(state="disabled")

        # ---------------------------------------------------------------- settings
        def seg_row(self, parent, options, current, on_change, bg=None):
            t = self.t
            btns = {}

            def paint(v):
                for k, b in btns.items():
                    on = (k == v)
                    b._bg = t["accent"] if on else t["card2"]
                    b._hover = t["accent"] if on else t["sel"]
                    b.config(bg=b._bg, fg=t["accent_fg"] if on else t["mute"],
                             font=("Segoe UI", 9, "bold" if on else "normal"))

            def pick(v):
                paint(v)
                on_change(v)
            row = tk.Frame(parent, bg=bg or t["card"])
            for v, txt in options:
                b = Btn(row, txt, lambda v=v: pick(v), t["card2"], t["mute"], t["sel"], 9, bold=False,
                        padx=12, pady=5)
                b.pack(side="left", padx=(0, 2))
                btns[v] = b
            paint(current)
            return row

        def build_settings(self, parent):
            t = self.t
            cols = tk.Frame(parent, bg=t["card"])
            cols.pack(fill="both", expand=True, padx=20, pady=12)
            left = tk.Frame(cols, bg=t["card"])
            right = tk.Frame(cols, bg=t["card"])
            left.pack(side="left", fill="both", expand=True, padx=(0, 16))
            right.pack(side="left", fill="both", expand=True)

            def head(p, txt):
                tk.Label(p, text=txt, bg=t["card"], fg=t["fg"], font=("Segoe UI", 11, "bold"),
                         anchor="w").pack(fill="x", pady=(10, 4))

            def note(p, txt):
                tk.Label(p, text=txt, bg=t["card"], fg=t["mute"], font=("Segoe UI", 8), anchor="w",
                         justify="left", wraplength=400).pack(fill="x", pady=(2, 0))

            head(left, "Appearance")
            self.seg_row(left, (("dark", "🌙 Dark"), ("light", "☀ Light")), self.cfg["theme"],
                         self.set_theme).pack(anchor="w")
            head(left, "Scanning")
            tk.Label(left, text="Default scan", bg=t["card"], fg=t["mute"], font=("Segoe UI", 9),
                     anchor="w").pack(fill="x")
            self.seg_row(left, (("quick", "Quick · 8 s"), ("deep", "Deep · 25 s")), self.cfg.get("mode", "quick"),
                         lambda v: self.set_mode(v)).pack(anchor="w", pady=(2, 8))
            tk.Label(left, text="Sensitivity", bg=t["card"], fg=t["mute"], font=("Segoe UI", 9),
                     anchor="w").pack(fill="x")
            self.seg_row(left, (("relaxed", "Relaxed"), ("normal", "Normal"), ("strict", "Strict")),
                         self.cfg.get("sens", "normal"), self.set_sens).pack(anchor="w", pady=(2, 0))
            note(left, "Strict flags lighter, throttled miners but may flag more normal programs. "
                       "Relaxed flags fewer false alarms. Applies to the next scan.")
            self.auto_var = tk.BooleanVar(value=bool(self.cfg.get("autoscan")))
            tk.Checkbutton(left, text="Scan automatically when Miner Hunter opens", variable=self.auto_var,
                           bg=t["card"], fg=t["fg"], selectcolor=t["card2"], activebackground=t["card"],
                           activeforeground=t["fg"], bd=0, highlightthickness=0, anchor="w",
                           command=self.save_auto).pack(fill="x", pady=(10, 0))
            tk.Checkbutton(left, text="Watch mode (re-scan on a timer)", variable=self.watch, bg=t["card"],
                           fg=t["fg"], selectcolor=t["card2"], activebackground=t["card"],
                           activeforeground=t["fg"], bd=0, highlightthickness=0, anchor="w",
                           command=self.toggle_watch).pack(fill="x", pady=(4, 2))
            self.seg_row(left, ((5, "Every 5 min"), (15, "Every 15 min"), (30, "Every 30 min")),
                         int(self.cfg.get("watch_min", 5)), self.set_watch_min).pack(anchor="w")

            # support card
            head(left, "Support")
            sc = tk.Frame(left, bg=t["card2"])
            sc.pack(fill="x", pady=(0, 4))
            tk.Label(sc, text="Enjoying Miner Hunter? It is free and open source.", bg=t["card2"], fg=t["fg"],
                     font=("Segoe UI", 9), anchor="w").pack(side="left", padx=12, pady=10)
            Btn(sc, "☕  Support me on Ko-fi", self.donate, "#ff5e5b", "#ffffff", "#ff7a77", 9,
                pady=6).pack(side="right", padx=10, pady=8)

            head(right, "Safe list")
            note(right, "Programs you marked “This is safe”. They will not be flagged again.")
            lf = tk.Frame(right, bg=t["card2"])
            lf.pack(fill="x", pady=(4, 4))
            self.safe_list = tk.Listbox(lf, height=5, bg=t["card2"], fg=t["fg"], relief="flat", bd=0,
                                        highlightthickness=0, selectbackground=t["sel"], selectforeground=t["fg"],
                                        font=("Segoe UI", 9), activestyle="none")
            self.safe_list.pack(fill="x", padx=6, pady=6)
            self.fill_safe()
            br = tk.Frame(right, bg=t["card"])
            br.pack(fill="x")
            Btn(br, "Remove selected", self.safe_remove, t["btn"], t["fg"], t["sel"], 9, pady=5).pack(side="left", padx=(0, 6))
            Btn(br, "Clear all", self.safe_clear, t["btn"], t["fg"], t["sel"], 9, pady=5).pack(side="left")

            head(right, "Your data")
            note(right, f"Settings and the undo log are stored in:\n{data_dir()}\nNothing is ever sent anywhere.")
            br2 = tk.Frame(right, bg=t["card"])
            br2.pack(fill="x", pady=(6, 0))
            Btn(br2, "Open settings folder", lambda: self.open_path(data_dir()), t["btn"], t["fg"], t["sel"], 9,
                pady=5).pack(side="left", padx=(0, 6))
            Btn(br2, "Open actions log", lambda: self.open_path(os.path.join(data_dir(), "actions.log")),
                t["btn"], t["fg"], t["sel"], 9, pady=5).pack(side="left", padx=(0, 6))
            Btn(br2, "Reset settings", self.reset_cfg, t["btn"], t["red"], t["sel"], 9, pady=5).pack(side="left")

            head(right, "About")
            when = self.cfg.get("agreed_at") or "not yet"
            note(right, f"Miner Hunter {VERSION} · free and open source (MIT) · use at your own risk\n"
                        f"Agreement accepted: {when}")
            br3 = tk.Frame(right, bg=t["card"])
            br3.pack(fill="x", pady=(6, 0))
            Btn(br3, "GitHub page", lambda: webbrowser.open(GITHUB_URL), t["btn"], t["fg"], t["sel"], 9,
                pady=5).pack(side="left", padx=(0, 6))
            Btn(br3, "What it checks", self.about, t["btn"], t["fg"], t["sel"], 9, pady=5).pack(side="left")

        def set_sens(self, v):
            self.cfg["sens"] = v
            save_cfg(self.cfg)

        def set_watch_min(self, v):
            self.cfg["watch_min"] = int(v)
            save_cfg(self.cfg)
            if self.watch.get():
                self.toggle_watch()

        def save_auto(self):
            self.cfg["autoscan"] = bool(self.auto_var.get())
            save_cfg(self.cfg)

        def fill_safe(self):
            self.safe_list.delete(0, "end")
            for p in self.cfg.get("ignore", []):
                self.safe_list.insert("end", p)
            if not self.cfg.get("ignore"):
                self.safe_list.insert("end", "(nothing yet)")

        def safe_remove(self):
            sel = self.safe_list.curselection()
            ign = self.cfg.get("ignore", [])
            if not sel or sel[0] >= len(ign):
                return
            ign.pop(sel[0])
            save_cfg(self.cfg)
            self.fill_safe()

        def safe_clear(self):
            if self.cfg.get("ignore") and messagebox.askyesno(APP, "Clear the whole safe list?"):
                self.cfg["ignore"] = []
                save_cfg(self.cfg)
                self.fill_safe()

        def open_path(self, p):
            try:
                if IS_WIN:
                    if not os.path.exists(p):
                        open(p, "a").close()
                    os.startfile(p)
                else:
                    messagebox.showinfo(APP, p)
            except Exception as e:
                messagebox.showerror(APP, str(e))

        def reset_cfg(self):
            if not messagebox.askyesno(APP, "Reset all settings (theme, scan options, safe list)?\n\n"
                                            "The undo log is kept."):
                return
            keep = (self.cfg.get("agreed"), self.cfg.get("agreed_at"))
            self.cfg = dict(DEFAULT_CFG)
            self.cfg["agreed"], self.cfg["agreed_at"] = keep
            save_cfg(self.cfg)
            self.watch.set(False)
            self.build(select=4)

        # ---------------------------------------------------------------- first-run agreement
        def agreement(self):
            t = self.t
            win = tk.Toplevel(self.root)
            win.title("Before you start")
            win.configure(bg=t["bg"])
            win.transient(self.root)
            win.resizable(False, False)
            w, h = 560, 450
            x = self.root.winfo_rootx() + max(0, (self.root.winfo_width() - w) // 2)
            y = self.root.winfo_rooty() + max(0, (self.root.winfo_height() - h) // 3)
            win.geometry(f"{w}x{h}+{x}+{y}")

            def quit_all():
                self.root.destroy()
            win.protocol("WM_DELETE_WINDOW", quit_all)
            tk.Label(win, text="Before you start", bg=t["bg"], fg=t["fg"],
                     font=("Segoe UI", 16, "bold")).pack(anchor="w", padx=24, pady=(20, 6))
            body = tk.Frame(win, bg=t["card"])
            body.pack(fill="both", expand=True, padx=24)
            pts = ("Miner Hunter only LOOKS for signs of crypto mining. A high score is a warning, not proof.",
                   "Games, video editors, AI tools and stress tests can look like miners. Read the reason first.",
                   "Stopping a program loses its unsaved work. Removing a startup entry changes how your PC starts.",
                   "It cannot see everything: rootkits, short bursts, browser tabs and protected Windows programs.",
                   "It is free and open source (MIT) and comes with NO warranty. You use it at your own risk.")
            for p in pts:
                tk.Label(body, text="•  " + p, bg=t["card"], fg=t["fg"], font=("Segoe UI", 10), anchor="w",
                         justify="left", wraplength=480).pack(fill="x", padx=16, pady=(10, 0))
            ok = tk.BooleanVar(value=False)
            bar = tk.Frame(win, bg=t["bg"])
            go = Btn(bar, "I agree — use at your own risk", lambda: None, t["btn"], t["mute"], t["btn"], 10, pady=10)

            def toggled():
                if ok.get():
                    go._bg, go._hover = t["accent"], t["accent"]
                    go.config(bg=t["accent"], fg=t["accent_fg"])
                    go._cmd = accept
                else:
                    go._bg, go._hover = t["btn"], t["btn"]
                    go.config(bg=t["btn"], fg=t["mute"])
                    go._cmd = lambda: None

            def accept():
                self.cfg["agreed"] = True
                self.cfg["agreed_at"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
                save_cfg(self.cfg)
                win.destroy()
                self.build(select=self.cur_tab())
                if self.cfg.get("autoscan"):
                    self.root.after(300, self.start_scan)
            tk.Checkbutton(win, text="I have read this and I understand", variable=ok, command=toggled,
                           bg=t["bg"], fg=t["fg"], selectcolor=t["card2"], activebackground=t["bg"],
                           activeforeground=t["fg"], bd=0, highlightthickness=0,
                           font=("Segoe UI", 10)).pack(anchor="w", padx=24, pady=(12, 6))
            bar.pack(fill="x", padx=24, pady=(0, 18))
            go.pack(side="left")
            Btn(bar, "I don't agree (quit)", quit_all, t["btn"], t["fg"], t["sel"], 10, pady=10).pack(side="left", padx=10)
            try:
                win.grab_set()
            except Exception:
                pass

        def about(self):
            messagebox.showinfo(
                f"About {APP}",
                f"{APP} {VERSION}\n\n"
                "What it checks:\n"
                " • known miner programs and disguised Windows names\n"
                " • mining pool addresses, wallets and settings in command lines\n"
                " • non-stop CPU and graphics-card use, and live pool connections\n"
                " • things that start with Windows (registry, folders, tasks, services, WMI)\n"
                " • Windows Defender history and exclusions\n\n"
                "What it cannot catch:\n"
                " • a miner hidden by a rootkit, or one that only runs for short bursts\n"
                " • which browser TAB is mining (press Shift+Esc in Edge/Chrome)\n"
                " • some protected Windows programs it is not allowed to open\n\n"
                "A high score means “looks like a miner”, not proof. Games and video editors can look busy too. "
                "Use “Check on VirusTotal” before you stop something you do not recognise.\n\n"
                f"Settings and the undo log live in:\n{data_dir()}")

    root = tk.Tk()
    try:
        tkfont.nametofont("TkDefaultFont").configure(family="Segoe UI", size=10)
    except Exception:
        pass
    app = App(root)
    root._app = app
    if "--demo" in sys.argv:
        app.result = demo_result()
        app.render(app.result)
        app.build(select=int(os.environ.get("MH_TEST_TAB", "0")))
    if not app.cfg.get("agreed") and not os.environ.get("MH_TEST_AGREED"):
        root.after(200, app.agreement)
    elif "--autoscan" in sys.argv or app.cfg.get("autoscan"):
        root.after(600, app.start_scan)
    if app.watch.get():
        app.watch_job = root.after(app.watch_ms(), app.watch_tick)
    root.mainloop()


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        res = scan("quick", lambda f, s: None, [])
        for f in res["findings"]:
            print(risk_label(f["score"]), f["score"], f["title"], "|", f["reasons"][:2])
        print("procs", len(res["procs"]), "startup", len(res["startup"]), "secs", round(res["seconds"], 1))
    else:
        main()
