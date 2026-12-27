#!/usr/bin/env python3
"""TOR SWITCH v2.2.2 by Ox-abdellah: transparent Tor proxy toggle for Kali / Debian. Run `torswitch help`."""
import argparse
import base64
import ipaddress
import fcntl
import json
import os
import pwd
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import textwrap
import threading
import time
import tty
import urllib.request

VERSION = "2.2.2"
BRAND = "Ox-abdellah"

TRANS_PORT = 9040
DNS_PORT = 5353
CONTROL_PORT = 9051
SOCKS_PORT = 9050
TORRC = "/etc/tor/torrc"
RESOLV = "/etc/resolv.conf"
STATE_DIR = "/var/lib/torswitch"
STATE_FILE = os.path.join(STATE_DIR, "state.json")
RESOLV_STATE = os.path.join(STATE_DIR, "resolv.json")
LOCK_FILE = "/run/torswitch.lock"
INSTALL_PATH = "/usr/local/bin/torswitch"
SBIN_LINK = "/usr/sbin/torswitch"  # so that `sudo torswitch` works (sudo secure_path)
BEGIN = "## TORSWITCH BEGIN"
END = "## TORSWITCH END"
DISABLED = "#TORSWITCH-DISABLED# "
NAT_CHAIN = "TORSWITCH_NAT"
FLT_CHAIN = "TORSWITCH_FLT"
FWD_CHAIN = "TORSWITCH_FWD"
LOCK_CHAIN = "TORSWITCH_LOCK"
DEB_PATH = "/usr/bin/torswitch"
UNIT_DIR = "/etc/systemd/system"
WATCHDOG_UNIT = "torswitch-watchdog.service"
LOCK_UNIT = "torswitch-lock.service"
BOOT_UNIT = "torswitch-boot.service"
MIN_INTERVAL = 10  # Tor rate-limits NEWNYM to about once per 10 seconds
VIRT_NET = "10.192.0.0/10"
LAN_NETS = ["192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8"]
COOKIE_PATHS = [
    "/run/tor/control.authcookie",
    "/var/run/tor/control.authcookie",
    "/var/lib/tor/control_auth_cookie",
]
CHECK_URL = "https://check.torproject.org/api/ip"
WIDTH = 56

COUNTRIES = dict(p.split(":") for p in (
    "de:Germany fr:France nl:Netherlands us:USA gb:UK se:Sweden ch:Switzerland "
    "at:Austria ca:Canada fi:Finland no:Norway dk:Denmark ro:Romania pl:Poland "
    "cz:Czechia ru:Russia ua:Ukraine it:Italy es:Spain pt:Portugal ie:Ireland "
    "is:Iceland lu:Luxembourg be:Belgium bg:Bulgaria md:Moldova lt:Lithuania "
    "lv:Latvia ee:Estonia hu:Hungary sk:Slovakia rs:Serbia jp:Japan sg:Singapore "
    "hk:HongKong kr:Korea au:Australia br:Brazil in:India ir:Iran tr:Turkey "
    "il:Israel ma:Morocco za:SouthAfrica"
).split())

COLOR = False
QUIET = False      # True while on/off/recover run behind the progress bar
WARNINGS = []      # warnings collected while QUIET
_lock = None

# ================================================================ UI
def paint(code, s):
    return f"\033[{code}m{s}\033[0m" if COLOR else str(s)

def green(s): return paint("32", s)
def red(s): return paint("31", s)
def yellow(s): return paint("33", s)
def cyan(s): return paint("36", s)
def bold(s): return paint("1", s)
def dim(s): return paint("2", s)

def info(m):
    if not QUIET:
        print(f"{cyan('[*]')} {m}")

def ok(m):
    if not QUIET:
        print(f"{green('[+]')} {m}")

def warn(m):
    if QUIET:
        WARNINGS.append(m)
    else:
        print(f"{yellow('[!]')} {m}")

def err(m):
    print(f"{red('[-]')} {m}", file=sys.stderr)

def header_lines():
    line = cyan("─" * WIDTH)
    return [line, bold(red(f"TOR SWITCH v{VERSION}".center(WIDTH))), bold(green(BRAND.center(WIDTH))), line]

def banner():
    if not QUIET:
        print("\n".join(header_lines()))

def check_row(flag_, label, detail=""):
    """flag_: True = pass, False = fail, None = info/warning."""
    mark = green("[✓]") if flag_ else (red("[✗]") if flag_ is False else yellow("[!]"))
    print(f"{mark} {label:<24}{detail}")

def human(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{int(n)} B" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"

def fmt_time(sec):
    return f"{sec // 3600:02d}:{sec % 3600 // 60:02d}:{sec % 60:02d}"

def flag(cc):
    if cc and len(cc) == 2 and cc.isalpha():
        return "".join(chr(0x1F1E6 + ord(c) - 97) for c in cc.lower())
    return "🌐"

def country(cc):
    if not cc:
        return "Unknown"
    return f"{flag(cc)} {COUNTRIES.get(cc.lower(), cc.upper())}"

class Progress:
    """Single-line progress bar used by on/off."""
    BAR = 30

    pct = 0

    def set(self, pct, text=""):
        self.pct = max(self.pct, min(100, int(pct)))
        n = self.BAR * self.pct // 100
        bar = "█" * n + "░" * (self.BAR - n)
        if sys.stdout.isatty():
            print(f"\r\033[K  [{green(bar)}] {self.pct:3d}%  {text}", end="", flush=True)

    def clear(self):
        if sys.stdout.isatty():
            print("\r\033[K", end="", flush=True)

# ================================================================ helpers
def run(cmd, check=True):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}\n{r.stderr.strip()}")
    return r

def has(binary):
    return shutil.which(binary) is not None

def safe(fn, *a):
    """Run a step and keep going if it fails. Returns False on failure."""
    try:
        fn(*a)
        return True
    except Exception as e:
        warn(f"{fn.__name__}: {e}")
        return False

def load_state():
    try:
        with open(STATE_FILE) as f:
            return json.load(f)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        warn(f"State file is unreadable or corrupted: {e}")
        return {}

def save_state(**kw):
    os.makedirs(STATE_DIR, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)  # bridges, country and backups are private
    with open(STATE_FILE + ".lock", "w") as lock:  # rotate / newnym run beside on / off
        fcntl.flock(lock, fcntl.LOCK_EX)
        st = load_state()
        st.update(kw)
        write_json(STATE_FILE, st)

def write_json(path, data):
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)  # atomic

def try_lock():
    global _lock
    f = open(LOCK_FILE, "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return False
    _lock = f
    return True

def release_lock():
    global _lock
    if _lock:
        _lock.close()
        _lock = None

def acquire_lock():
    if not try_lock():
        err("Another torswitch operation is running. Wait for it to finish.")
        sys.exit(1)

def os_name():
    try:
        with open("/etc/os-release") as f:
            return re.search(r'^PRETTY_NAME="?([^"\n]*)', f.read(), re.M).group(1)
    except (OSError, AttributeError):
        return "Unknown"

def tor_user():
    for name in ("debian-tor", "tor", "_tor"):
        try:
            pwd.getpwnam(name)
            return name
        except KeyError:
            continue
    raise RuntimeError("Could not find the Tor system user (debian-tor / tor).")

# ================================================================ setup / self-healing
def ensure_deps():
    """Install missing packages automatically."""
    if not has("systemctl"):
        raise RuntimeError("systemd is required.")
    need = [p for p, present in (("tor", has("tor")),
                                 ("iptables", has("iptables") and has("ip6tables"))) if not present]
    if not need:
        return
    if not has("apt-get"):
        raise RuntimeError(f"Missing packages: {' '.join(need)}. Install them manually.")
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    for step in (["install", "-y", *need], ["update"], ["install", "-y", *need]):
        r = subprocess.run(["apt-get", *step], capture_output=True, text=True, env=env)
        if step[0] == "install" and r.returncode == 0:
            return
    raise RuntimeError(f"Could not install: {' '.join(need)}")

def install_self():
    src = os.path.realpath(__file__)
    if src == DEB_PATH:  # installed from the .deb
        return
    if os.path.realpath(INSTALL_PATH) != src:
        tmp = INSTALL_PATH + ".tmp"
        shutil.copy2(src, tmp)
        os.chmod(tmp, 0o755)
        os.replace(tmp, INSTALL_PATH)  # also replaces a dangling symlink
        ok(f"Installed to {INSTALL_PATH}")
    if os.path.realpath(SBIN_LINK) != os.path.realpath(INSTALL_PATH):
        if os.path.lexists(SBIN_LINK):
            os.remove(SBIN_LINK)
        os.symlink(INSTALL_PATH, SBIN_LINK)
        ok(f"Symlink created: {SBIN_LINK}")

def preflight(p):
    """Everything `on` needs before touching the network. Returns the Tor user."""
    p.set(4, "Checking system tools")
    p.set(8, "Checking dependencies")
    ensure_deps()
    p.set(12, "Checking Tor user")
    user = tor_user()
    p.set(16, "Cleaning previous session")
    stale_cleanup()
    p.set(19, "Checking Tor configuration")
    os.makedirs(os.path.dirname(TORRC), exist_ok=True)
    return user

def stale_cleanup():
    """Leftovers from an old session (e.g. after a reboot): resolv.conf points to Tor but no rules exist."""
    if os.path.exists(RESOLV_STATE) and not rules_active() and not locked():
        warn("Found leftovers from an old session and cleaned them up.")
        safe(restore_resolv)
        safe(unconfigure_torrc)
        save_state(active=False, since=None)

# ================================================================ torrc
CONFLICT_RE = re.compile(r"^[ \t]*(TransPort|DNSPort|ControlPort)\b", re.M | re.I)

def strip_block(text):
    return re.sub(re.escape(BEGIN) + r".*?" + re.escape(END) + r"\n?", "", text, flags=re.S)

def configure_torrc():
    os.makedirs(STATE_DIR, exist_ok=True)
    text = ""
    if os.path.exists(TORRC):
        orig = os.path.join(STATE_DIR, "torrc.orig")
        if not os.path.exists(orig):
            shutil.copy2(TORRC, orig)
        with open(TORRC) as f:
            text = strip_block(f.read())
    # self-heal: disable conflicting user settings (restored by `off`)
    text = CONFLICT_RE.sub(lambda m: DISABLED + m.group(0), text)
    st = load_state()
    extra = []
    if st.get("country"):
        text = re.sub(r"^[ \t]*(ExitNodes|StrictNodes)\b", lambda m: DISABLED + m.group(0), text, flags=re.M | re.I)
        extra += [f"ExitNodes {{{st['country']}}}", "StrictNodes 1"]
    if st.get("bridges"):
        if not pt_binary():
            raise RuntimeError("obfs4proxy is not installed.")
        text = re.sub(r"^[ \t]*(UseBridges|Bridge|ClientTransportPlugin)\b",
                      lambda m: DISABLED + m.group(0), text, flags=re.M | re.I)
        extra += ["UseBridges 1", f"ClientTransportPlugin obfs4 exec {pt_binary()}"]
        extra += [f"Bridge {b}" for b in st["bridges"]]
    block = "\n".join([BEGIN, f"VirtualAddrNetworkIPv4 {VIRT_NET}", "AutomapHostsOnResolve 1",
                       f"TransPort {TRANS_PORT}", f"DNSPort {DNS_PORT}", f"ControlPort {CONTROL_PORT}",
                       "CookieAuthentication 1", *extra, END]) + "\n"
    with open(TORRC, "w") as f:
        f.write(text.rstrip() + "\n\n" + block)

def unconfigure_torrc():
    if not os.path.exists(TORRC):
        return
    with open(TORRC) as f:
        text = f.read()
    if BEGIN in text or DISABLED in text:
        with open(TORRC, "w") as f:
            f.write(strip_block(text).replace(DISABLED, "").rstrip() + "\n")

def torrc_conflicts():
    try:
        with open(TORRC) as f:
            return CONFLICT_RE.findall(strip_block(f.read()))
    except OSError:
        return []

# ================================================================ resolv.conf
def resolv_is_ours():
    try:
        with open(RESOLV) as f:
            return "# torswitch" in f.read()
    except OSError:
        return False

def set_resolv():
    os.makedirs(STATE_DIR, exist_ok=True)
    first = not os.path.exists(RESOLV_STATE)
    # Also refresh the backup when something else (new Wi-Fi) rewrote resolv.conf
    if first or (os.path.lexists(RESOLV) and not resolv_is_ours()):
        if os.path.islink(RESOLV):  # may be dangling: do not open it
            write_json(RESOLV_STATE, {"link": os.readlink(RESOLV)})
        else:
            with open(RESOLV) as f:
                content = f.read()
            if first or "nameserver" in content:
                write_json(RESOLV_STATE, {"content": content})
    tmp = RESOLV + ".torswitch"
    with open(tmp, "w") as f:
        f.write("# torswitch\nnameserver 127.0.0.1\n")
    os.chmod(tmp, 0o644)  # must stay readable even with a strict root umask
    os.replace(tmp, RESOLV)  # atomic: resolv.conf is never missing

def restore_resolv():
    """Restore the original file; if NetworkManager already wrote a new one, keep it."""
    if not os.path.exists(RESOLV_STATE):
        return
    try:
        with open(RESOLV_STATE) as f:
            state = json.load(f)
        kind, value = ("link", state["link"]) if "link" in state else ("content", state["content"])
    except (ValueError, KeyError, TypeError):
        os.replace(RESOLV_STATE, RESOLV_STATE + ".bad")  # do not block every later recovery
        raise RuntimeError("DNS backup is corrupted. Run: sudo torswitch recover")
    if resolv_is_ours() or not os.path.lexists(RESOLV):
        if os.path.lexists(RESOLV):
            os.remove(RESOLV)
        if kind == "link":
            os.symlink(value, RESOLV)
        else:
            with open(RESOLV, "w") as f:
                f.write(value)
            os.chmod(RESOLV, 0o644)
    os.remove(RESOLV_STATE)

# ================================================================ tor service
def tor_unit():
    """Debian's tor.service is only a wrapper that stays "active" when Tor dies: use tor@default there."""
    r = run(["systemctl", "cat", "tor@default.service"], check=False)
    return "tor@default" if r.returncode == 0 else "tor"

def tor_is_active():
    return run(["systemctl", "is-active", "--quiet", tor_unit()], check=False).returncode == 0

def restart_tor():
    run(["systemctl", "restart", tor_unit()])

def stop_tor():
    run(["systemctl", "stop", "tor@default"], check=False)
    run(["systemctl", "stop", "tor"], check=False)

# ================================================================ ControlPort
def _read_reply(s):
    buf = ""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            raise RuntimeError("Tor closed the control connection.")
        buf += chunk.decode(errors="replace")
        if buf.startswith("250"):
            if buf == "250 OK\r\n" or buf.endswith("\r\n250 OK\r\n"):
                return buf
        elif buf.endswith("\r\n"):
            return buf

def control(commands, timeout=10, strict=True):
    cookie = None
    for p in COOKIE_PATHS:
        if os.path.exists(p):
            with open(p, "rb") as f:
                cookie = f.read().hex()
            break
    if cookie is None:
        raise RuntimeError("Tor control cookie not found.")
    s = socket.create_connection(("127.0.0.1", CONTROL_PORT), timeout=timeout)
    try:
        out = []
        for c in [f"AUTHENTICATE {cookie}"] + commands:
            s.sendall((c + "\r\n").encode())
            r = _read_reply(s)
            if strict and not r.startswith("250"):
                raise RuntimeError(f"Tor control: {r.strip()}")
            out.append(r)
        return out[1:]
    finally:
        s.close()

def wait_bootstrap(on_progress=None, timeout=120):
    end, last = time.monotonic() + timeout, -1
    while time.monotonic() < end:
        try:
            m = re.search(r"PROGRESS=(\d+)", control(["GETINFO status/bootstrap-phase"])[0])
            prog = int(m.group(1)) if m else last
            if on_progress and prog != last:
                on_progress(prog)
            last = prog
            if prog >= 100:
                return
        except (OSError, RuntimeError):
            pass
        time.sleep(1)
    raise RuntimeError("Tor did not finish bootstrapping in time.")

# ================================================================ circuits
CIRC_RE = re.compile(r"^(\d+) BUILT (\S+) (.*)$")
HOP_RE = re.compile(r"\$?([0-9A-Fa-f]{40})(?:[~=](\S*))?")
RELAY_CACHE = {}  # fingerprint -> (ip, country code)

def reply_lines(text):
    """Drop the "250-key=" / "250+key=" prefix: a single entry arrives on that same line."""
    return re.sub(r"^250[-+][\w/-]+=", "", text, flags=re.M)

def parse_circuits(text):
    circs = []
    for line in reply_lines(text).splitlines():
        m = CIRC_RE.match(line)
        if not m or not re.search(r"\bPURPOSE=(GENERAL|CONFLUX_LINKED)\b", m.group(3)):
            continue
        hops = []
        for h in m.group(2).split(","):
            hm = HOP_RE.match(h)
            if hm:
                hops.append({"fp": hm.group(1).upper(), "nick": hm.group(2) or "", "ip": None, "cc": None})
        if len(hops) >= 3:
            circs.append({"id": m.group(1), "hops": hops})
    return circs

def get_circuits():
    return parse_circuits(control(["GETINFO circuit-status"])[0])

def enrich(circs):
    """Add the IP and country of every relay (Tor's own GeoIP database, cached)."""
    todo = sorted({h["fp"] for c in circs for h in c["hops"]} - set(RELAY_CACHE))
    if todo:
        ips = {}
        for fp, r in zip(todo, control([f"GETINFO ns/id/{fp}" for fp in todo], strict=False)):
            m = re.search(r"^r \S+ \S+ \S+ \S+ \S+ (\d+\.\d+\.\d+\.\d+) ", r, re.M)
            if m:
                ips[fp] = m.group(1)
        uniq, ccs = sorted(set(ips.values())), {}
        for ip, r in zip(uniq, control([f"GETINFO ip-to-country/{ip}" for ip in uniq], strict=False) if uniq else []):
            m = re.search(r"=([a-z?]{2})", r)
            if m and m.group(1) != "??":
                ccs[ip] = m.group(1)
        RELAY_CACHE.update({fp: (ip, ccs.get(ip)) for fp, ip in ips.items()})
    for c in circs:
        for h in c["hops"]:
            h["ip"], h["cc"] = RELAY_CACHE.get(h["fp"], (None, None))

def pick_current(circs, stream_text, public_ip=None):
    """The circuit that carries the most active streams (fallback: exit IP match, then first)."""
    if not circs:
        return None
    counts = {}
    for m in re.finditer(r"^\d+ SUCCEEDED (\d+) ", reply_lines(stream_text), re.M):
        counts[m.group(1)] = counts.get(m.group(1), 0) + 1
    best = max(circs, key=lambda c: counts.get(c["id"], 0))
    if counts.get(best["id"], 0) > 0:
        return best
    for c in circs:
        if public_ip and c["hops"][-1]["ip"] == public_ip:
            return c
    return None  # never guess which circuit is in use

def ensure_circuits(timeout=30):
    """Wait for at least one ready circuit; if none appears, request a new identity once."""
    end, nudged = time.monotonic() + timeout, False
    while time.monotonic() < end:
        try:
            if get_circuits():
                return
            if not nudged and time.monotonic() > end - timeout / 2:
                nudged = True
                control(["SIGNAL NEWNYM"])
        except (OSError, RuntimeError):
            pass
        time.sleep(2)
    raise RuntimeError("Tor built no usable circuit in time.")

# ================================================================ firewall
def ipt(tool, *args):
    return run([tool, "-w", *args])

def hooked(tool, table, chain):
    if not has(tool):
        return False
    return run([tool, "-w", "-t", table, "-C", "OUTPUT", "-j", chain], check=False).returncode == 0

CHAINS = (("iptables", "nat", NAT_CHAIN), ("iptables", "filter", FLT_CHAIN), ("iptables", "filter", FWD_CHAIN),
          ("ip6tables", "filter", FLT_CHAIN), ("ip6tables", "filter", FWD_CHAIN))

def chain_exists(tool, table, chain):
    """Absent only when iptables says so. If it cannot be checked, assume the chain exists."""
    if not has(tool):
        return False
    r = run([tool, "-w", "-t", table, "-S", chain], check=False)
    if r.returncode == 1 and re.search(r"No chain|does not exist", r.stderr):
        return False
    if r.returncode != 0:
        message = f"Cannot verify {tool} {table} {chain}: {r.stderr.strip()}"
        if message not in WARNINGS:
            WARNINGS.append(message)
    return True

def rules_active():
    """True if ANY TorSwitch rule chain is left, complete or partial."""
    return any(chain_exists(*c) for c in CHAINS)

def backup_firewall():
    os.makedirs(STATE_DIR, exist_ok=True)
    for tool, name in (("iptables-save", "iptables.v4.bak"), ("ip6tables-save", "iptables.v6.bak")):
        if has(tool):
            r = run([tool], check=False)
            if r.returncode == 0:
                with open(os.path.join(STATE_DIR, name), "w") as f:
                    f.write(r.stdout)

def remove_lock():
    for tool in ("iptables", "ip6tables"):
        if not has(tool):
            continue
        for hook in ("OUTPUT", "FORWARD"):
            while run([tool, "-w", "-D", hook, "-j", LOCK_CHAIN], check=False).returncode == 0:
                pass
        run([tool, "-w", "-F", LOCK_CHAIN], check=False)
        run([tool, "-w", "-X", LOCK_CHAIN], check=False)

def remove_chains(keep_lock=False):
    if not keep_lock:
        remove_lock()
    for tool in ("iptables", "ip6tables"):
        if not has(tool):
            continue
        for table, chain in (("nat", NAT_CHAIN), ("filter", FLT_CHAIN)):
            while run([tool, "-w", "-t", table, "-D", "OUTPUT", "-j", chain], check=False).returncode == 0:
                pass
            run([tool, "-w", "-t", table, "-F", chain], check=False)
            run([tool, "-w", "-t", table, "-X", chain], check=False)
        while run([tool, "-w", "-D", "FORWARD", "-j", FWD_CHAIN], check=False).returncode == 0:
            pass
        run([tool, "-w", "-F", FWD_CHAIN], check=False)
        run([tool, "-w", "-X", FWD_CHAIN], check=False)

def rule_plan(user):
    """Every chain we need: (tool, table, chain, hooked built-in chain, rules in order)."""
    owner = ["-m", "owner", "--uid-owner", user]
    redirect = lambda port: ["-j", "REDIRECT", "--to-ports", str(port)]
    # NAT: redirect DNS and TCP to Tor
    nat = [owner + ["-j", "RETURN"],
           ["-p", "udp", "--dport", "53"] + redirect(DNS_PORT),
           ["-o", "lo", "-j", "RETURN"], ["-d", "127.0.0.0/8", "-j", "RETURN"],
           ["-d", VIRT_NET, "-p", "tcp"] + redirect(TRANS_PORT)]
    nat += [["-d", n, "-j", "RETURN"] for n in LAN_NETS]
    nat += [["-p", "tcp", "--tcp-flags", "FIN,SYN,RST,ACK", "SYN"] + redirect(TRANS_PORT)]

    # Filter: kill switch. After REDIRECT the destination is 127.0.0.1 but the interface may stay wlan0.
    flt = [owner + ["-j", "ACCEPT"], ["-o", "lo", "-j", "ACCEPT"], ["-d", "127.0.0.0/8", "-j", "ACCEPT"]]
    # no DNS leak to the router: TCP, and UDP flows that conntrack saw before the NAT rules
    flt += [["-p", p, "--dport", "53", "-j", "REJECT"] for p in ("tcp", "udp")]
    flt += [["-d", VIRT_NET, "-j", "REJECT"]]  # Tor's virtual addresses must not reach the LAN
    flt += [["-d", n, "-j", "ACCEPT"] for n in LAN_NETS]
    flt += [["-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"], ["-j", "REJECT"]]

    # Forwarded traffic (Docker, VMs, hotspot) does not pass through OUTPUT: block it
    fwd = [["-p", p, "--dport", "53", "-j", "REJECT"] for p in ("udp", "tcp")]
    fwd += [["-s", a, "-d", b, "-j", "ACCEPT"] for a in LAN_NETS for b in LAN_NETS]
    fwd += [["-j", "REJECT"]]

    # IPv6: block everything (Tor cannot transparently proxy IPv6)
    flt6 = [owner + ["-j", "ACCEPT"], ["-o", "lo", "-j", "ACCEPT"], ["-d", "::1/128", "-j", "ACCEPT"], ["-j", "REJECT"]]
    return (("iptables", "nat", NAT_CHAIN, "OUTPUT", nat), ("iptables", "filter", FLT_CHAIN, "OUTPUT", flt),
            ("iptables", "filter", FWD_CHAIN, "FORWARD", fwd), ("ip6tables", "filter", FLT_CHAIN, "OUTPUT", flt6),
            ("ip6tables", "filter", FWD_CHAIN, "FORWARD", [["-j", "REJECT"]]))

def apply_rules(user):
    for tool, table, chain, hook, rules in rule_plan(user):  # any failure raises, so `on` rolls back
        t = ["-t", table] if table != "filter" else []
        ipt(tool, *t, "-N", chain)
        for rule in rules:
            ipt(tool, *t, "-A", chain, *rule)
        ipt(tool, *t, "-I", hook, "1", "-j", chain)
    bad = firewall_errors(user)
    if bad:
        raise RuntimeError(f"Firewall verification failed: {', '.join(bad)}")
    save_state(rules=fw_fingerprint())

def firewall_errors(user):
    """Ask the kernel whether every planned rule is loaded, nothing was added, and each hook is first."""
    bad = []
    for tool, table, chain, hook, rules in rule_plan(user):
        base = [tool, "-w", "-t", table]
        if run(base + ["-S", hook], check=False).stdout.splitlines()[1:2] != [f"-A {hook} -j {chain}"]:
            bad.append(f"{tool} {table} {hook} hook")
        body = run(base + ["-S", chain], check=False)
        count = sum(line.startswith("-A ") for line in body.stdout.splitlines())
        if (body.returncode != 0 or count != len(rules)
                or any(run(base + ["-C", chain, *rule], check=False).returncode != 0 for rule in rules)):
            bad.append(f"{tool} {table} {chain}")
    return bad

# ================================================================ verify
def check_ip(retries=3, timeout=20):
    req = urllib.request.Request(CHECK_URL, headers={"User-Agent": "Mozilla/5.0"})
    # ignore http(s)_proxy variables: a proxy would bypass the transparent routing
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for i in range(retries):
        try:
            with opener.open(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode())
        except Exception:
            if i == retries - 1:
                raise
            time.sleep(2)

def verify_tor():
    try:
        data = check_ip()
    except Exception:
        raise RuntimeError("Could not verify the Tor connection.")
    if not data.get("IsTor"):
        raise RuntimeError(f"Exit IP {data.get('IP')} is not a Tor IP.")

def request_newnym():
    wait = 10 - (time.time() - load_state().get("last_newnym", 0))
    if wait > 0:  # Tor limits identity changes to about once per 10 seconds
        time.sleep(min(wait, 10) + 1)
    control(["SIGNAL NEWNYM"])
    save_state(last_newnym=time.time())

# ================================================================ bridges / country
def parse_country(cc):
    if not cc:
        return None
    if not re.fullmatch(r"[A-Za-z]{2}", cc):
        raise ValueError("--country needs a 2 letter code, e.g. de")
    return cc.lower()

def valid_bridge(line):
    m = re.fullmatch(r"obfs4 (\S+):(\d{1,5}) [0-9A-Fa-f]{40} cert=([A-Za-z0-9+/]{70}) iat-mode=[012]", line)
    if not m or not 0 < int(m.group(2)) < 65536:
        return False
    host = m.group(1)
    try:
        v6 = host.startswith("[") and host.endswith("]")
        ip = ipaddress.ip_address(host[1:-1] if v6 else host)
        return (ip.version == 6) == v6 and len(base64.b64decode(m.group(3) + "==")) == 52
    except ValueError:
        return False

def load_bridges(path):
    """One obfs4 bridge per line, with or without the leading 'Bridge'."""
    if not path:
        return []
    out = []
    with open(path) as f:
        for line in f:
            line = re.sub(r"^Bridge\s+", "", line.strip())
            if not line or line.startswith("#"):
                continue
            if not valid_bridge(line):
                raise ValueError(f"Invalid obfs4 bridge line: {line[:40]}")
            if line not in out:
                out.append(line)
    if not out:
        raise ValueError("No bridges found in the file.")
    return out

def pt_binary():
    return shutil.which("obfs4proxy") or shutil.which("lyrebird")

def ensure_obfs4():
    if not pt_binary():
        run(["apt-get", "install", "-y", "obfs4proxy"])
    if not pt_binary():
        raise RuntimeError("obfs4proxy is not installed.")

# ================================================================ watchdog (fail closed)
def fw_fingerprint():
    """Current text of our chains plus the first rule of every hooked built-in chain."""
    out = []
    for tool, table, chain, hook in (("iptables", "nat", NAT_CHAIN, "OUTPUT"),
                                     ("iptables", "filter", FLT_CHAIN, "OUTPUT"),
                                     ("iptables", "filter", FWD_CHAIN, "FORWARD"),
                                     ("ip6tables", "filter", FLT_CHAIN, "OUTPUT"),
                                     ("ip6tables", "filter", FWD_CHAIN, "FORWARD")):
        body = run([tool, "-w", "-t", table, "-S", chain], check=False)
        top = run([tool, "-w", "-t", table, "-S", hook], check=False).stdout.splitlines()[1:2]
        out.append([body.returncode, body.stdout, top])
    return out

def locked():
    """True if any emergency lock chain exists (maybe partial)."""
    return any(chain_exists(t, "filter", LOCK_CHAIN) for t in ("iptables", "ip6tables"))

def lock_missing():
    """Lock parts that are NOT verified, e.g. ['ip6tables FORWARD']."""
    bad = []
    for tool in ("iptables", "ip6tables"):
        rules = run([tool, "-w", "-S", LOCK_CHAIN], check=False).stdout
        for hook in ("OUTPUT", "FORWARD"):
            top = run([tool, "-w", "-S", hook], check=False).stdout.splitlines()[1:2]
            if f"-A {LOCK_CHAIN} -j DROP" not in rules or top != [f"-A {hook} -j {LOCK_CHAIN}"]:
                bad.append(f"{tool} {hook}")
    return bad

def lockdown():
    """Block everything except loopback. Returns the parts that could NOT be verified."""
    for tool in ("iptables", "ip6tables"):
        steps = [("-N", LOCK_CHAIN), ("-F", LOCK_CHAIN), ("-A", LOCK_CHAIN, "-o", "lo", "-j", "ACCEPT"),
                 ("-A", LOCK_CHAIN, "-j", "DROP"), ("-I", "OUTPUT", "1", "-j", LOCK_CHAIN),
                 ("-I", "FORWARD", "1", "-j", LOCK_CHAIN)]
        body = [f"-N {LOCK_CHAIN}", f"-A {LOCK_CHAIN} -o lo -j ACCEPT", f"-A {LOCK_CHAIN} -j DROP"]
        try:
            if run([tool, "-w", "-S", LOCK_CHAIN], check=False).stdout.splitlines() == body:
                steps = steps[4:]  # flushing it would open a gap; only re-insert the jumps
        except Exception as e:
            warn(f"{tool}: {e}")
        for step in steps:  # keep going: each part is verified afterwards
            try:
                run([tool, "-w", *step], check=False)
            except Exception as e:
                warn(f"{tool}: {e}")
    return lock_missing()

def bootstrapped():
    try:
        return "PROGRESS=100" in control(["GETINFO status/bootstrap-phase"])[0]
    except (OSError, RuntimeError):
        return False

ROUTED = ("PROTECTED", "UNMONITORED", "CONNECTING")  # safe to make web requests

def protection_state():
    """OFF, BLOCKED, PARTIAL, DEGRADED, CONNECTING, UNMONITORED or PROTECTED."""
    if locked():
        return "PARTIAL" if lock_missing() else "BLOCKED"
    if not rules_active():
        return "OFF"
    if not firewall_intact() or not resolv_is_ours():
        return "DEGRADED"
    if not (tor_is_active() and bootstrapped()):
        return "CONNECTING"
    if run(["systemctl", "is-active", "--quiet", WATCHDOG_UNIT], check=False).returncode != 0:
        return "UNMONITORED"
    return "PROTECTED"

def firewall_intact():
    saved = load_state().get("rules")
    return bool(saved) and saved == fw_fingerprint()

def notify(message):
    print(message, flush=True)
    if has("wall"):
        run(["wall", message], check=False)

def watch_once(expected):
    """One check. Returns False once lockdown has been triggered."""
    if fw_fingerprint() != expected:
        report_lock(lockdown())
        return False
    if not resolv_is_ours() and safe(set_resolv):
        notify("TorSwitch: DNS settings were changed and have been restored.")
    if not tor_is_active():
        notify("TorSwitch: Tor stopped. Firewall rules are still in place. Restarting Tor.")
        safe(restart_tor)
    elif not bootstrapped():
        print("TorSwitch: Tor is running but not fully connected.", flush=True)
    return True

def report_lock(missing):
    notify("TorSwitch: firewall rules changed. " + (f"BLOCK NOT VERIFIED ({', '.join(missing)}): disconnect the network."
           if missing else "Internet BLOCKED.") + " Run: sudo torswitch recover")

def cmd_watchdog():
    expected = load_state().get("rules")
    if not expected:
        err("No saved rules. Run: sudo torswitch on")
        sys.exit(1)
    while watch_once(expected):
        time.sleep(2)
    while True:  # stay alive and keep the lock in place until `off` / `recover` stops us
        time.sleep(2)
        if lock_missing():
            report_lock(lockdown())

# ================================================================ systemd units
def bin_path():
    return DEB_PATH if os.path.realpath(__file__) == DEB_PATH else INSTALL_PATH

def write_units():
    install_self()
    exe = bin_path()
    units = {
        WATCHDOG_UNIT: f"[Unit]\nDescription=TorSwitch watchdog\n[Service]\nExecStart={exe} watchdog\nRestart=on-failure\n",
        LOCK_UNIT: ("[Unit]\nDescription=TorSwitch firewall before network\nDefaultDependencies=no\n"
                    "After=local-fs.target netfilter-persistent.service nftables.service ufw.service\nWants=network-pre.target\nBefore=network-pre.target\n"
                    f"[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart={exe} boot-lock\n"
                    "[Install]\nWantedBy=sysinit.target\n"),
        BOOT_UNIT: (f"[Unit]\nDescription=TorSwitch connect at boot\nRequires={LOCK_UNIT}\n"
                    f"After={LOCK_UNIT} network-online.target\nWants=network-online.target\n"
                    f"[Service]\nType=oneshot\nExecStart={exe} boot-connect\nTimeoutStartSec=600\n"
                    "[Install]\nWantedBy=multi-user.target\n"),
    }
    for name, text in units.items():
        with open(os.path.join(UNIT_DIR, name), "w") as f:
            f.write(text)
    run(["systemctl", "daemon-reload"])

def start_watchdog():
    write_units()
    run(["systemctl", "restart", WATCHDOG_UNIT])

def stop_watchdog():
    run(["systemctl", "stop", WATCHDOG_UNIT], check=False)

def cmd_boot(action):
    if action == "enable":
        ensure_deps()
        write_units()
        run(["systemctl", "enable", LOCK_UNIT, BOOT_UNIT])
        ok("Boot protection enabled. If Tor cannot connect at boot, the internet stays blocked.")
    elif action == "disable":
        run(["systemctl", "disable", LOCK_UNIT, BOOT_UNIT], check=False)
        ok("Boot protection disabled for future startups. The current network state is unchanged.")
    else:
        err("Use: torswitch boot enable|disable")
        sys.exit(2)

def cmd_boot_lock():
    try:
        # Close everything first, so restarting this unit never leaves an unprotected gap
        if lock_missing() and lockdown():
            raise RuntimeError("Could not lock the network.")
        remove_chains(keep_lock=True)
        user = tor_user()
        apply_rules(user)  # raises unless verified, while the network is still locked
        remove_lock()
        if locked() or firewall_errors(user):
            raise RuntimeError("Firewall is not correct after removing the lock.")
    except Exception:
        report_lock(lockdown())  # never let the network come up unprotected
        raise

def cmd_boot_connect():
    try:
        if not firewall_intact():  # e.g. another firewall service replaced the rules
            report_lock(lockdown())
            raise RuntimeError("Boot firewall rules are missing or changed.")
        configure_torrc()
        restart_tor()
        wait_bootstrap(timeout=240)
        set_resolv()
        ensure_circuits()
        verify_tor()
        save_state(active=True, since=int(time.time()))
        start_watchdog()
    except Exception as e:
        notify(f"TorSwitch boot failed: {e}. Firewall: {'verified' if firewall_intact() else 'NOT VERIFIED'}. "
               "Run: sudo torswitch recover")
        safe(start_watchdog)  # keep guarding the rules that stay in place
        raise

# ================================================================ leaktest
ONION = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"

def dns_query(name):
    q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00\x00\x01\x00\x01"
    return q

def onion_answer(data):
    """True only for a well-formed reply to our question with an A record in VIRT_NET."""
    try:
        ident, flags, qd, an = struct.unpack("!4H", data[:8])
        # response bit set; opcode, truncation and rcode all zero
        if ident != 0x1234 or not flags & 0x8000 or flags & 0x7A0F or qd != 1 or not an:
            return False
        question = dns_query(ONION)[12:]
        if data[12:12 + len(question)].lower() != question.lower():
            return False
        i, found = 12 + len(question), False
        for _ in range(an):
            while data[i]:
                if data[i] >= 0xC0:
                    if ((data[i] & 0x3F) << 8 | data[i + 1]) >= i:
                        return False
                    i += 1
                    break
                i += data[i] + 1
            i += 1
            rtype, rclass, _ttl, size = struct.unpack("!HHIH", data[i:i + 10])
            i += 10
            if i + size > len(data):
                return False
            if rtype == 1 and rclass == 1 and size == 4:
                found = ipaddress.ip_address(data[i:i + 4]) in ipaddress.ip_network(VIRT_NET)
            i += size
        return found
    except (IndexError, struct.error, ValueError):
        return False

def probe(kind, addr, payload=b"", family=socket.AF_INET):
    """"open" (got through), "rejected" (actively refused) or "unknown"."""
    try:
        with socket.socket(family, kind) as s:
            s.settimeout(5)
            s.connect(addr)
            if kind == socket.SOCK_DGRAM:
                s.send(payload)
                s.recv(512)
        return "open"
    except (PermissionError, ConnectionRefusedError):
        return "rejected"
    except OSError:
        return "unknown"

def udp_reply(addr, payload):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        try:
            s.connect(addr)
            s.send(payload)
            return s.recv(512)
        except OSError:
            return None

def gateway():
    m = re.search(r"default via (\S+)", run(["ip", "-4", "route", "show", "default"], check=False).stdout)
    return m.group(1) if m else None

def leak_results():
    """Yields (label, True = pass / False = fail / None = inconclusive)."""
    intact = firewall_intact()
    yield "Firewall integrity", intact and not locked()
    if not intact and not locked():
        return  # probing now would send real traffic outside Tor
    yield "DNS configuration", resolv_is_ours()
    yield "Tor bootstrap", bootstrapped()
    try:
        yield "Exit IP is Tor", bool(check_ip(retries=2, timeout=20).get("IsTor"))
    except Exception:
        yield "Exit IP is Tor", None
    r = udp_reply(("8.8.8.8", 53), dns_query(ONION))
    yield "DNS goes through Tor", None if r is None else onion_answer(r)
    verdict = {"open": False, "rejected": True, "unknown": None}
    yield "UDP refused (NTP)", verdict[probe(socket.SOCK_DGRAM, ("162.159.200.1", 123), b"\x1b" + 47 * b"\0")]
    gw = gateway()
    if gw and not any(ipaddress.ip_address(gw) in ipaddress.ip_network(n) for n in LAN_NETS):
        gw = None  # a public gateway is redirected to Tor: the probe would mean nothing
    yield "TCP DNS to router", verdict[probe(socket.SOCK_STREAM, (gw, 53))] if gw else None
    yield "IPv6 refused", verdict[probe(socket.SOCK_STREAM, ("2606:4700:4700::1111", 443), family=socket.AF_INET6)]

def cmd_leaktest():
    if not (rules_active() or locked()):
        err("TorSwitch is off. Run: sudo torswitch on")
        sys.exit(1)
    results = []
    for label, passed in leak_results():
        check_row(passed, label, "" if passed is not None else "inconclusive")
        results.append(passed)
    if False in results:
        print(red("LEAK TEST FAILED"))
        sys.exit(1)
    if None in results:
        print(yellow("No leak seen, but some tests were inconclusive"))
        sys.exit(2)
    print(green("All leak tests passed") + " (only the tests listed above)")

# ================================================================ commands: on / off / recover
def rollback():
    """Returns True only if the network is verifiably back to normal."""
    results = [safe(fn) for fn in (stop_watchdog, remove_chains, restore_resolv, unconfigure_torrc, stop_tor)]
    save_state(active=False, since=None)
    return all(results) and not (rules_active() or locked() or resolv_is_ours())

def finish(message):
    global QUIET
    QUIET = False
    print()
    print(green(f"[✓] {message}"))
    for w in WARNINGS:
        print(f"{yellow('[!]')} {w}")

def cmd_on(country_code=None, bridges=()):
    global QUIET
    WARNINGS.clear()
    if locked():
        print(yellow("Network is BLOCKED by the watchdog. Run: sudo torswitch recover"))
        return False
    if rules_active():  # re-running would drop the rules while Tor restarts (leak)
        print(yellow(f"Rules already present (state: {protection_state()}). Run: sudo torswitch off"))
        return False
    QUIET = True
    p = Progress()
    try:
        p.set(2, "Preflight checks")
        user = preflight(p)
        save_state(country=country_code, bridges=list(bridges))
        if bridges:
            ensure_obfs4()
        p.set(22, "Creating backups")
        backup_firewall()
        remove_chains()
        p.set(26, "Configuring Tor")
        configure_torrc()
        p.set(28, "Blocking direct traffic")
        apply_rules(user)
        p.set(30, "Starting Tor")
        restart_tor()
        wait_bootstrap(lambda x: p.set(30 + x * 0.4, "Connecting to the Tor network"))
        p.set(72, "Protecting DNS")
        set_resolv()
        p.set(88, "Building circuits")
        ensure_circuits()
        p.set(94, "Verifying Tor connection")
        verify_tor()
        start_watchdog()
    except (Exception, KeyboardInterrupt) as e:
        p.clear()
        clean = rollback()
        QUIET = False
        print(red(f"[✗] TOR SWITCH FAILED: {e or 'interrupted'}"), file=sys.stderr)
        print(yellow("    Rolled back. YOU ARE NOT PROTECTED." if clean else
                     "    Rollback INCOMPLETE. Run: sudo torswitch recover"), file=sys.stderr)
        for w in WARNINGS:
            print(f"    {w}", file=sys.stderr)
        sys.exit(1)
    save_state(active=True, since=int(time.time()))
    p.set(100, "Done")
    finish("TOR SWITCH ENABLED")

def cmd_off():
    global QUIET
    QUIET = True
    WARNINGS.clear()
    p = Progress()
    p.set(5, "Preparing")
    results = []
    for fn, pct, text in ((stop_watchdog, 10, "Stopping watchdog"), (remove_chains, 20, "Removing firewall rules"),
                          (restore_resolv, 45, "Restoring DNS"), (unconfigure_torrc, 65, "Restoring Tor configuration"),
                          (stop_tor, 85, "Stopping Tor")):
        p.set(pct, text)
        results.append(safe(fn))
    save_state(active=False, since=None)
    p.set(100, "Done")
    if not all(results) or rules_active() or locked() or resolv_is_ours():
        QUIET = False
        print()
        err("Restore INCOMPLETE. Run: sudo torswitch recover")
        for w in WARNINGS:
            err(w)
        sys.exit(1)
    finish("TOR SWITCH DISABLED")

def cmd_recover():
    banner()
    warn("Recovery mode: restoring everything...")
    results = [safe(fn) for fn in (stop_watchdog, remove_chains, restore_resolv, unconfigure_torrc, stop_tor)]
    if resolv_is_ours():  # no backup available: let NetworkManager rewrite it
        run(["systemctl", "restart", "NetworkManager"], check=False)
        time.sleep(2)
        if resolv_is_ours():
            with open(RESOLV, "w") as f:
                f.write("nameserver 1.1.1.1\nnameserver 9.9.9.9\n")
            warn("Wrote a temporary DNS (1.1.1.1).")
    save_state(active=False, since=None)
    if not all(results) or rules_active() or locked() or resolv_is_ours():
        err("Recovery INCOMPLETE. Reboot, and if boot protection is on run: sudo torswitch boot disable")
        return False
    ok("Done. The normal network was restored.")
    return True

def cmd_newnym():
    banner()
    if protection_state() not in ROUTED:
        err("TorSwitch is not protecting the network. Run: sudo torswitch status")
        sys.exit(1)
    info("Requesting a new identity...")
    try:
        request_newnym()
        time.sleep(2)
        ok(f"Observed exit IP (may be unchanged): {check_ip(retries=2, timeout=15).get('IP')}")
    except Exception as e:
        err(f"Failed: {e} (is Tor running? try: sudo torswitch on)")
        sys.exit(1)

def cmd_rotate(interval=60):
    banner()
    if not rules_active():
        err("TorSwitch is off. Run: sudo torswitch on")
        sys.exit(1)
    info(f"New circuits every {interval}s (the IP may repeat). Press Ctrl+C to stop.")
    try:
        while protection_state() in ROUTED:
            started = time.monotonic()
            try:
                request_newnym()
                time.sleep(3)
                ok(f"{time.strftime('%H:%M:%S')}  observed exit IP: {check_ip(retries=2, timeout=15).get('IP')}")
            except Exception as e:
                warn(f"Rotation failed: {e}")
            time.sleep(max(0, interval - (time.monotonic() - started)))
        info("Protection is off or not intact. Rotation stopped.")
    except KeyboardInterrupt:
        print()
        info("Rotation stopped. Tor is still on.")

def cmd_install():
    banner()
    info("Checking dependencies...")
    try:
        ensure_deps()
    except RuntimeError as e:
        err(str(e))
        sys.exit(1)
    install_self()
    save_state(setup_done=True, version=VERSION)
    ok("Setup complete. Run: sudo torswitch on")

def cmd_doctor():
    banner()
    problems = 0
    fix = "Run: sudo torswitch on"

    def chk(flag_, label, detail="", hint=""):
        nonlocal problems
        check_row(flag_, label, detail)
        if flag_ is False:
            problems += 1
            if hint:
                print(f"      → {hint}")

    chk(os.geteuid() == 0, "Root")
    check_row(True, "Operating System", os_name())
    for b in ("tor", "iptables", "ip6tables", "systemctl"):
        chk(has(b), b, hint=fix + " (installs missing packages)")
    up = tor_is_active()
    check_row(True if up else None, "Tor service", "running" if up else "stopped (normal when off)")
    if up:
        try:
            control(["GETINFO version"])
            chk(True, "ControlPort + cookie")
        except Exception as e:
            chk(False, "ControlPort + cookie", hint=str(e)[:60])
    conf = torrc_conflicts()
    chk(not conf, "torrc conflicts", ",".join(conf), fix + " (fixes it automatically)")
    if rules_active():
        chk(up, "Tor with active rules", hint="Run: sudo torswitch recover")
        chk(resolv_is_ours(), "DNS -> Tor", hint=fix)
        chk(hooked("iptables", "filter", FLT_CHAIN), "Kill switch")
        chk(hooked("ip6tables", "filter", FLT_CHAIN) or not has("ip6tables"), "IPv6 blocked")
    else:
        chk(not os.path.exists(RESOLV_STATE) and not resolv_is_ours(), "Leftovers",
            hint="Run: sudo torswitch recover")
    print()
    print(green("  Result: SYSTEM READY") if not problems
          else red(f"  Result: {problems} problem(s)") + "  ->  sudo torswitch recover")

# ================================================================ live dashboard
_slow = {"t": 0.0, "data": {}}
_id_lock = threading.Lock()

def slow_checks():
    """Service / firewall state, refreshed every 3 seconds (spawns processes)."""
    if time.monotonic() - _slow["t"] >= 3:
        _slow["t"] = time.monotonic()
        _slow["data"] = {"state": protection_state(), "tor": tor_is_active(), "rules": rules_active(), "dns": resolv_is_ours(),
                         "kill": hooked("iptables", "filter", FLT_CHAIN),
                         "ipv6": hooked("ip6tables", "filter", FLT_CHAIN)}
    return _slow["data"]

class IPWatcher(threading.Thread):
    """Looks up the public IP in the background so the dashboard never blocks."""

    def __init__(self):
        super().__init__(daemon=True)
        self.ip = None
        self.is_tor = None
        self.checked = 0.0
        self._gen = 0
        self._kick = threading.Event()
        self._delay = 0

    def kick(self, delay=3):
        self._delay = delay
        self._gen += 1  # results requested before this are dropped
        self.ip = self.is_tor = None
        self._kick.set()

    def drop(self):
        """Forget the address, including one from a request that is still running."""
        self._gen += 1
        self.ip = self.is_tor = None

    def fetch(self):
        gen = self._gen
        try:
            if protection_state() not in ROUTED:  # never contact the check site with the real IP
                raise RuntimeError("not routed through Tor")
            data = check_ip(retries=1, timeout=10)
            ip, is_tor = data.get("IP"), bool(data.get("IsTor"))
        except Exception:
            ip = is_tor = None  # never show an old IP as current
        if gen == self._gen:
            self.ip, self.is_tor, self.checked = ip, is_tor, time.monotonic()

    def run(self):
        while True:
            time.sleep(self._delay)
            self._delay = 0
            self.fetch()
            self._kick.wait(20)
            self._kick.clear()

def snapshot(watcher):
    d = dict(slow_checks())
    d["protected"] = d["state"] == "PROTECTED"
    d["locked"] = locked()
    since = load_state().get("since")
    d["uptime"] = int(time.time() - since) if d["protected"] and since else None
    if d["state"] not in ROUTED:
        watcher.drop()  # an old address must not reappear later
    d["ip_age"] = int(time.monotonic() - watcher.checked)
    d.update(ip=watcher.ip, is_tor=watcher.is_tor, circs=[], current=None, read=None, written=None)
    if d["tor"]:
        try:
            rep = control(["GETINFO circuit-status", "GETINFO stream-status",
                           "GETINFO traffic/read", "GETINFO traffic/written"], strict=False)
            circs = parse_circuits(rep[0])
            enrich(circs)
            d["circs"], d["current"] = circs, pick_current(circs, rep[1], watcher.ip)
            m = re.search(r"=(\d+)", rep[2])
            d["read"] = int(m.group(1)) if m else None
            m = re.search(r"=(\d+)", rep[3])
            d["written"] = int(m.group(1)) if m else None
        except (OSError, RuntimeError):
            pass
    return d

def render(d, notice="", menu=True):
    L = header_lines() + [""]

    def r(label, value):
        L.append(f"{label:<12} : {value}")

    def mark(flag_, yes, no):
        return green("✓ " + yes) if flag_ else dim("✗ " + no)

    paint_state = {"PROTECTED": green, "CONNECTING": yellow, "OFF": red}.get(d["state"], red)
    r("Status", paint_state("● " + d["state"]))
    if d["state"] != "OFF":
        r("Note", dim("LAN traffic (not DNS) bypasses Tor"))
    if d["state"] not in ROUTED:
        r("Public IP", dim("not checked (Tor is not routing)"))
    elif d["ip"]:
        r("Public IP", d["ip"] + dim(f" ({d['ip_age']}s ago)") + ("" if d["is_tor"] else yellow("  (real IP, not Tor)")))
    else:
        r("Public IP", dim("checking..."))
    cur = d["current"]
    r("Exit Country", country(cur["hops"][-1]["cc"]) if cur else dim("-"))
    r("Tor Circuits", str(len(d["circs"])) if d["tor"] else dim("-"))
    if cur:
        L += ["", "Likely Circuit"]
        for i, h in enumerate(cur["hops"]):
            branch = "└──" if i == len(cur["hops"]) - 1 else "├──"
            name = country(h["cc"]) if h["cc"] else (h["nick"] or "?")
            L.append(f"{branch} {name:<18} {h['ip'] or '?'}")
    L.append("")
    r("DNS", mark(d["dns"], "Protected", "Not protected"))
    r("IPv6", mark(d["ipv6"], "Blocked", "Not blocked"))
    r("Kill Switch", mark(d["kill"], "Enabled", "Disabled"))
    if d["read"] is not None:
        r("Traffic", f"↑ {human(d['written'] or 0)}   ↓ {human(d['read'])}")
    if d["uptime"] is not None:
        r("Uptime", fmt_time(d["uptime"]))
    if menu:
        L += ["", f"{cyan('[1]')} Change Identity", f"{cyan('[2]')} Help",
              f"{cyan('[3]')} Recover", f"{cyan('[0]')} Exit"]
        if d.get("state") == "OFF":
            L += ["", dim("Tor is off. Run: sudo torswitch on")]
        if notice:
            L += ["", yellow(notice)]
    return L

def read_key(fd, timeout):
    if select.select([fd], [], [], timeout)[0]:
        return os.read(fd, 1).decode(errors="ignore").lower()
    return ""

def identity_job(watcher, say):
    if not _id_lock.acquire(False):
        return
    try:
        say("Requesting a new identity...", 20)
        request_newnym()
        watcher.kick()
        say("New identity requested.", 4)
    except Exception as e:
        say(f"Identity change failed: {e}", 6)
    finally:
        _id_lock.release()

def help_screen(fd):
    sys.stdout.write("\033[2J\033[H")
    print_help()
    print("  Press any key to go back")
    sys.stdout.flush()
    select.select([fd], [], [])
    os.read(fd, 16)

def dashboard(interval=60):
    global QUIET
    QUIET = True
    if try_lock():
        stale_cleanup()
        release_lock()
    QUIET = False
    watcher = IPWatcher()
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        watcher.fetch()
        print("\n".join(render(snapshot(watcher), menu=False)))
        return
    watcher.start()
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    ui = {"text": "", "until": 0.0}
    confirm_until = 0.0
    next_rotate = None  # None = auto rotation off

    def say(text, secs=5):
        ui["text"], ui["until"] = text, time.time() + secs

    try:
        tty.setcbreak(fd)
        sys.stdout.write("\033[?25l\033[2J")
        while True:
            now = time.time()
            data = snapshot(watcher)
            if next_rotate is not None and now >= next_rotate:
                next_rotate = now + interval
                if data["protected"]:
                    threading.Thread(target=identity_job, args=(watcher, say), daemon=True).start()
            frame = render(data, ui["text"] if now < ui["until"] else "")
            state = "OFF" if next_rotate is None else f"ON, next in {max(0, int(next_rotate - now))}s"
            frame.append(f"{cyan('[4]')} Auto new circuits every {interval}s: {state}")
            sys.stdout.write("\033[H" + "".join(line + "\033[K\n" for line in frame) + "\033[J")
            sys.stdout.flush()
            key = read_key(fd, 1.0)
            if key in ("0", "q"):
                break
            if key == "1":
                threading.Thread(target=identity_job, args=(watcher, say), daemon=True).start()
            elif key == "4":
                next_rotate = now if next_rotate is None else None
            elif key == "2":
                help_screen(fd)
                sys.stdout.write("\033[2J")
            elif key == "3":
                if now < confirm_until:
                    confirm_until = 0.0
                    next_rotate = None
                    if not try_lock():
                        say("Another operation is running. Try again.", 5)
                        continue
                    QUIET = True
                    try:
                        recovered = cmd_recover()
                    finally:
                        QUIET = False
                        release_lock()
                    _slow["t"] = 0.0
                    watcher.kick(1)
                    say("Recovered: network restored." if recovered else "Recovery INCOMPLETE. Run: sudo torswitch recover", 6)
                else:
                    confirm_until = now + 5
                    say("Press [3] again to confirm: this stops Tor and restores the network.", 5)
    except KeyboardInterrupt:
        pass
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
        sys.stdout.write("\033[?25h\n")
        sys.stdout.flush()

# ================================================================ jail: torswitch -p COMMAND
# The command runs in its own network namespace that has ONLY a loopback interface.
# Its single way out is 127.0.0.1:9050 -> Unix socket -> Tor SOCKS. Raw sockets, UDP and
# packet sockets have nowhere to go, so a tool that ignores the proxy fails instead of leaking.
def pump(a, b):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def relay(client, connect):
    with client:
        try:
            upstream = connect()
        except OSError:
            return
        with upstream:
            back = threading.Thread(target=pump, args=(upstream, client), daemon=True)
            back.start()
            pump(client, upstream)
            back.join()

def serve(server, connect):
    def loop():
        while True:
            try:
                client, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=relay, args=(client, connect), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()

def unix_connect(path):
    s = socket.socket(socket.AF_UNIX)
    try:
        s.connect(path)
    except OSError:
        s.close()
        raise
    return s

def invoking_user():
    """(uid, gid, groups) of the person who ran sudo; "nobody" when started as plain root."""
    uid = int(os.environ.get("SUDO_UID") or 0)
    pw = pwd.getpwuid(uid) if uid else pwd.getpwnam("nobody")
    return pw.pw_uid, pw.pw_gid, os.getgrouplist(pw.pw_name, pw.pw_gid)

def proxychains_conf(secret):
    # a fresh user/password per run makes Tor use separate circuits (IsolateSOCKSAuth)
    return ("strict_chain\nquiet_mode\nproxy_dns\nremote_dns_subnet 224\n"
            "tcp_read_time_out 30000\ntcp_connect_time_out 30000\n"
            f"[ProxyList]\nsocks5 127.0.0.1 {SOCKS_PORT} torswitch {secret}\n")

def cmd_proxy(command):
    if not command:
        err("Use: sudo torswitch -p COMMAND [ARGS], e.g. torswitch -p nmap -sT -Pn -n example.com")
        return 2
    state = protection_state()
    if state not in ROUTED:
        err(f"TorSwitch is not protecting the network ({state}). Run: sudo torswitch on")
        return 1
    if not has("unshare"):
        err("`unshare` is missing (package util-linux).")
        return 1
    if not has("proxychains4"):
        info("Installing proxychains4...")
        run(["apt-get", "install", "-y", "proxychains4"], check=False)
    if not has("proxychains4"):
        err("Could not install proxychains4.")
        return 1
    try:
        socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=5).close()
    except OSError:
        err(f"Tor SOCKS port {SOCKS_PORT} is closed. Check `SocksPort` in {TORRC}.")
        return 1
    uid, gid, _ = invoking_user()
    with tempfile.TemporaryDirectory(prefix="torswitch-") as tmp:
        sock, conf = os.path.join(tmp, "socks"), os.path.join(tmp, "proxychains.conf")
        with open(conf, "w") as f:
            f.write(proxychains_conf(os.urandom(8).hex()))
        server = socket.socket(socket.AF_UNIX)
        server.bind(sock)
        server.listen(128)
        for path, mode in ((tmp, 0o700), (conf, 0o600), (sock, 0o600)):
            os.chown(path, uid, gid)
            os.chmod(path, mode)
        serve(server, lambda: socket.create_connection(("127.0.0.1", SOCKS_PORT)))
        try:
            return subprocess.call(["unshare", "--net", "--", sys.executable, "-I",
                                    os.path.realpath(__file__), "jail", tmp, *command])
        finally:
            server.close()

def loopback_up():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        fcntl.ioctl(s, 0x8914, struct.pack("16sH22x", b"lo", 0x1 | 0x40))  # SIOCSIFFLAGS: UP|RUNNING

def cmd_jail(tmp, command):
    """Internal: runs inside the new namespace."""
    if [name for _, name in socket.if_nameindex() if name != "lo"]:
        err("Not an isolated namespace. Refusing to run.")
        return 1
    loopback_up()
    server = socket.socket()
    server.bind(("127.0.0.1", SOCKS_PORT))
    server.listen(128)
    serve(server, lambda: unix_connect(os.path.join(tmp, "socks")))
    uid, gid, groups = invoking_user()  # unprivileged: it cannot switch back to the real network
    child = None
    try:
        child = subprocess.Popen(["proxychains4", "-q", "-f", os.path.join(tmp, "proxychains.conf"), *command],
                                 user=uid, group=gid, extra_groups=groups)
        return child.wait()
    except KeyboardInterrupt:
        return child.wait() if child else 130
    except OSError as e:
        err(f"Could not start {command[0]}: {e}")
        return 127

def proxy_main(argv):
    """Handled before argparse, so that options such as nmap's -p reach the command."""
    if os.geteuid() != 0:
        err("This tool must be run with sudo.")
        return 1
    try:
        if argv[0] == "jail":
            return cmd_jail(argv[1], argv[2:])
        return cmd_proxy(argv[1:])
    except KeyboardInterrupt:
        return 130

# ================================================================ help
HELP_COMMANDS = [
    ("on", "Start Tor and route TCP + DNS (except LAN) through it. Fixes missing packages and settings automatically. Rolls back if anything fails."),
    ("off", "Turn everything off and restore the normal network. Your own firewall rules are never touched."),
    ("status", "Open the live dashboard: protection state, exit IP and country, current circuit, DNS, kill switch, traffic."),
    ("newnym", "Request a new Tor identity (new circuits; the exit IP may not change) from the command line."),
    ("rotate", "Change identity every 60s (or -i SECONDS, minimum 10) until Ctrl+C."),
    ("-p CMD", "Run a tool isolated behind Tor: torswitch -p nmap -sT -Pn -n HOST. TCP only; raw and UDP traffic cannot leave."),
    ("on options", "--country de chooses the exit country. --bridges FILE uses obfs4 bridges."),
    ("leaktest", "Test exit IP, DNS, UDP, router DNS and IPv6."),
    ("boot", "boot enable / boot disable: protection from system startup."),
    ("doctor", "Run a full health check and print a fix hint next to every problem."),
    ("recover", "Emergency mode: remove all torswitch rules, restore DNS and torrc, stop Tor. Use it if the internet stops working."),
    ("install", "Register the torswitch command in /usr/local/bin. Run it again after downloading a newer version to upgrade."),
    ("help", "Show this help."),
    ("(none)", "Same as status."),
]
HELP_ON_STEPS = [
    ("1. Preflight", "Check root, tor, iptables, ip6tables and systemd. Install anything missing automatically."),
    ("2. Backup", "Save the firewall rules, torrc and resolv.conf to /var/lib/torswitch/."),
    ("3. Configure Tor", "Add a managed block to /etc/tor/torrc (TransPort 9040, DNSPort 5353, ControlPort 9051). Conflicting settings are disabled and restored by off."),
    ("4. Firewall", "Redirect TCP + DNS to Tor, enable the kill switch and block IPv6, before Tor connects."),
    ("5. Start Tor", "Start the Tor service and wait for 100% bootstrap."),
    ("6. DNS", "Point /etc/resolv.conf to 127.0.0.1 so DNS queries go through Tor."),
    ("7. Verify", "Check that your exit IP is a Tor IP. If not, everything is rolled back."),
]
HELP_KEYS = [
    ("1", "Change Identity: request a new Tor identity (new circuits; the exit IP may not change)."),
    ("2", "Help: show this screen."),
    ("3", "Recover: stop Tor and restore the network. Press 3 twice to confirm."),
    ("4", "Auto change IP on/off. Works while the dashboard is open."),
    ("0", "Exit: close the dashboard. Tor keeps running."),
]
HELP_FIELDS = [
    ("Status", "PROTECTED = Tor is running AND the traffic rules are active."),
    ("Public IP", "The IP the internet sees. It should be a Tor exit IP."),
    ("Exit Country", "Country of the exit relay of the current circuit."),
    ("Tor Circuits", "Number of ready Tor circuits (managed automatically by Tor)."),
    ("Likely Circuit", "The circuit carrying your traffic: entry (guard), middle and exit relays with country and IP."),
    ("DNS", "Protected = DNS queries go through Tor (no DNS leaks)."),
    ("IPv6", "Blocked = IPv6 is rejected because Tor cannot proxy it."),
    ("Kill Switch", "Enabled = any traffic that does not go through Tor is blocked."),
    ("Traffic", "Bytes sent and received by Tor since it started."),
    ("Uptime", "Time since `on` finished."),
]
HELP_SAFETY = [
    ("Own chains", "Only TORSWITCH_* iptables chains are used. Your rules are never flushed."),
    ("Order", "Firewall rules are applied before Tor starts, so nothing leaks while it connects."),
    ("Backups", "Saved in /var/lib/torswitch/ before any change."),
    ("SSH", "An existing SSH session is cut while Tor is on (kill switch)."),
    ("Reboot", "Protection returns at boot only after: sudo torswitch boot enable"),
    ("Watchdog", "Checks every 2s. If rules change (even by Docker), all traffic is blocked until recover."),
    ("Anonymity", "Tor hides your IP, not your identity. Logging in to personal accounts still identifies you. Use Tor Browser for sensitive browsing."),
]
def table(headers, rows, widths, indent="  "):
    def sep(l, m, r):
        return indent + l + m.join("─" * (w + 2) for w in widths) + r

    def line(cells, styles):
        wrapped = [textwrap.wrap(c, w) or [""] for c, w in zip(cells, widths)]
        for i in range(max(len(c) for c in wrapped)):
            parts = [" " + st((c[i] if i < len(c) else "").ljust(w)) + " "
                     for c, w, st in zip(wrapped, widths, styles)]
            print(indent + "│" + "│".join(parts) + "│")

    print(sep("┌", "┬", "┐"))
    line(headers, [lambda t: bold(cyan(t))] * len(widths))
    print(sep("├", "┼", "┤"))
    for r in rows:
        line(r, [lambda t: bold(green(t))] + [lambda t: t] * (len(widths) - 1))
    print(sep("└", "┴", "┘"))

def print_help():
    print("\n".join(header_lines()))
    print("\n  Routes ALL your traffic through Tor with one command and")
    print("  restores everything with another (transparent proxy).")
    print(f"\n  Usage: {bold('sudo torswitch [command]')}\n")
    for title, headers, rows, widths in (
        ("COMMANDS", ("Command", "Description"), HELP_COMMANDS, (10, 56)),
        ("WHAT `on` DOES", ("Step", "What happens"), HELP_ON_STEPS, (16, 50)),
        ("DASHBOARD KEYS", ("Key", "Action"), HELP_KEYS, (6, 60)),
        ("DASHBOARD FIELDS", ("Field", "Meaning"), HELP_FIELDS, (16, 50)),
        ("SAFETY AND NOTES", ("Topic", "Details"), HELP_SAFETY, (12, 54)),
    ):
        print(bold(f"  {title}"))
        table(headers, rows, widths)
        print()

# ================================================================ main
def main():
    global COLOR
    if sys.argv[1:2] in (["-p"], ["jail"]):
        COLOR = sys.stdout.isatty()
        sys.exit(proxy_main(sys.argv[1:]))
    p = argparse.ArgumentParser(prog="torswitch", add_help=False)
    p.add_argument("command", nargs="?", metavar="command",
                   choices=["on", "off", "status", "newnym", "rotate", "leaktest", "boot", "watchdog", "boot-lock", "boot-connect", "doctor", "recover", "install", "help"])
    p.add_argument("-i", "--interval", type=int, default=60)
    p.add_argument("action", nargs="?", choices=["enable", "disable"])
    p.add_argument("--country")
    p.add_argument("--bridges", metavar="FILE")
    p.add_argument("-V", "--version", action="store_true")
    p.add_argument("-h", "--help", action="store_true")
    args = p.parse_args()
    cmd = args.command
    COLOR = sys.stdout.isatty()

    if args.version:
        print(f"TorSwitch v{VERSION} by {BRAND}")
        return
    if args.help or cmd == "help":
        print_help()
        return
    if args.action and cmd != "boot":
        p.error("enable/disable only work with `boot`")
    if os.geteuid() != 0:
        err("This tool must be run with sudo.")
        sys.exit(1)
    interval = max(MIN_INTERVAL, args.interval)
    if interval != args.interval and cmd in (None, "status", "rotate"):
        warn(f"Minimum interval is {MIN_INTERVAL}s; using {MIN_INTERVAL}.")
    if cmd == "rotate":  # no lock, so `off` can run in another terminal
        cmd_rotate(interval)
        return
    if cmd == "watchdog":
        return cmd_watchdog()
    if cmd == "leaktest":
        return cmd_leaktest()
    try:
        cc, bridges = parse_country(args.country), load_bridges(args.bridges)
    except (ValueError, OSError) as e:
        err(str(e))
        sys.exit(2)
    if (cc or bridges) and cmd != "on":
        err("--country and --bridges only work with `on`.")
        sys.exit(2)
    if cc:
        warn("Choosing an exit country shrinks the exit pool and reduces anonymity.")
    if cmd in ("off", "recover"):  # interrupt a boot connection that holds the lock
        run(["systemctl", "stop", BOOT_UNIT], check=False)
        time.sleep(1)
    if cmd not in (None, "status", "newnym", "doctor"):
        acquire_lock()

    actions = {"on": lambda: cmd_on(cc, bridges), "boot": lambda: cmd_boot(args.action),
               "boot-lock": cmd_boot_lock, "boot-connect": cmd_boot_connect, "off": cmd_off, "status": lambda: dashboard(interval), "newnym": cmd_newnym,
               "doctor": cmd_doctor, "recover": cmd_recover, "install": cmd_install, None: lambda: dashboard(interval)}
    try:
        if actions[cmd]() is False:
            sys.exit(1)
    except KeyboardInterrupt:
        print()
        err("Interrupted. If the internet stopped working run: sudo torswitch recover")
        sys.exit(130)

if __name__ == "__main__":
    main()
