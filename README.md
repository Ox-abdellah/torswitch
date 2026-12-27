# TorSwitch v2.2.2

**English** · [العربية](README.ar.md) · [Français](README.fr.md)

[![tests](https://github.com/Ox-abdellah/torswitch/actions/workflows/test.yml/badge.svg)](https://github.com/Ox-abdellah/torswitch/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform: Kali / Debian](https://img.shields.io/badge/platform-Kali%20%2F%20Debian-orange.svg)](https://www.kali.org/)

> **Status: experimental.** TorSwitch has not yet been integration tested on a real Kali / Debian system with a live Tor connection. Read [Security status](#tests-and-verification) and [Limits](#limits-and-known-risks) before relying on it.
>
> **Screenshots in this README are labeled Demo where system state is simulated.** The demo views use synthetic values and mocked system commands; they do not show a live Tor connection.

## What is TorSwitch?

TorSwitch is a Python command-line tool for Kali Linux and Debian systems. It routes the system's TCP connections and DNS queries through Tor using `iptables`, blocks traffic that TorSwitch does not know how to route safely, monitors its own rules with a fail-closed watchdog, and restores the previous network configuration with one command.

It is designed for test and lab machines where a transparent Tor gateway is useful, while keeping the recovery path explicit and auditable.

## The problem it solves

Enabling a transparent Tor proxy manually involves several moving parts: backing up firewall rules, configuring Tor's `TransPort` and `DNSPort`, blocking IPv6 and non-TCP traffic, changing DNS safely, verifying that the exit IP is really a Tor exit, and undoing everything when a command fails or the rules are changed by another service. A partial setup can silently send traffic outside Tor.

TorSwitch packages those steps into a small set of commands and **fails closed**: firewall rules are installed and verified before Tor starts, and if the rules are changed later the watchdog locks the network instead of leaving it exposed. When `on` fails, it rolls back the configuration and explicitly tells the user that the machine is **not protected**.

## Features in v2.2.2

- Redirects system TCP connections and DNS queries to Tor through `iptables`.
- Rejects other traffic (UDP, ICMP, IPv6, forwarded traffic). LAN traffic except DNS stays direct.
- Verifies the loaded firewall rules against the planned rules before saving them.
- Watches its rules every 2 seconds; if they change, it triggers an emergency network lock.
- Restores DNS, Tor configuration and firewall rules with `off` or `recover`.
- Supports a chosen exit country (`on --country de`) and obfs4 bridges (`on --bridges FILE`).
- Runs one command in an isolated network namespace whose only exit is Tor SOCKS (`-p COMMAND`).
- Provides a live dashboard (`status`), `newnym`, `rotate -i`, `leaktest`, `doctor`, and `boot enable` / `boot disable`.
- Installs from source with `sudo python3 torswitch.py install`, or from the Debian package built by `build_deb.sh`.
- Includes 43 unit tests with mocked system commands and a GitHub Actions workflow for syntax checks, tests and package verification.

## How it works (architecture)

1. **Preflight and backup.** Checks the root user, systemd, `tor`, `iptables`, `ip6tables`, and the Tor system user. Saves firewall rules (when the tools are available) and configuration backups under `/var/lib/torswitch/` with private permissions.
2. **Configure Tor.** Adds a managed `## TORSWITCH BEGIN` / `## TORSWITCH END` block to `/etc/tor/torrc` (`TransPort 9040`, `DNSPort 5353`, `ControlPort 9051`). Conflicting settings are disabled with a marker and restored by `off`.
3. **Firewall.** Before Tor is restarted, creates only its own `TORSWITCH_*` chains: NAT redirects TCP and DNS to Tor; filter rejects everything else; forwarded traffic is rejected except LAN-to-LAN traffic; IPv6 is rejected. The loaded rules are verified through the kernel.
4. **DNS.** Writes `/etc/resolv.conf` with `nameserver 127.0.0.1`, backing up the previous file or symlink first.
5. **Verification.** Starts Tor, waits for 100% bootstrap, waits for usable circuits, and checks `check.torproject.org` to confirm the observed exit IP is a Tor IP. Any failure triggers rollback.
6. **Watchdog.** A systemd service checks the firewall fingerprint, DNS and Tor every 2 seconds. If the rules change, it restores DNS if needed, restarts Tor if it stopped, and locks the network when the rules are no longer intact.

With `boot enable`, the early boot unit locks the network first, installs and verifies the rules, and only then removes the lock. The boot connection unit connects Tor and starts the watchdog.

### Isolated tools (`-p`)

```bash
sudo torswitch -p nmap -sT -Pn -n -p 80,443 example.com
sudo torswitch -p curl https://check.torproject.org/api/ip
```

`torswitch -p` creates a new network namespace with only a loopback interface. The command runs as the invoking user (unprivileged, so it cannot switch back to the real network). `proxychains4` sends its TCP connections through a local relay to Tor's SOCKS port, with a fresh per-run credential for circuit isolation. Raw sockets and UDP have nowhere to go and fail closed.

TCP only: SYN scans and UDP scans do not work. Programs that ignore `proxychains` — including many Go tools — get no network unless configured to use `socks5://127.0.0.1:9050` through the namespace relay. The feature requires `util-linux` (`unshare`) and `proxychains4`.

## Requirements and compatibility

- **Operating system:** Kali Linux or Debian with **systemd**.
- **Python:** 3.9 or newer. The script uses POSIX-only modules (`fcntl`, `pwd`, `termios`, `tty`) and is not a Windows/macOS application.
- **Required tools:** `tor`, `iptables` (with `ip6tables`), `iproute2`, `systemd`, `util-linux`.
- **Optional tools:** `proxychains4` for `-p`; `obfs4proxy` for `--bridges`.
- Most required packages are normally present on Kali/Debian. `on`/`install` attempt to install missing `tor` and `iptables` packages with `apt-get`, but the other dependencies must be available.
- **Not tested in v2.2.2:** live Tor, real Kali hardware or VM, systemd boot and reboot, `.deb` installation, Docker, VPN. Native nftables tables are not inspected.

## Installation

### From source

```bash
git clone https://github.com/Ox-abdellah/torswitch.git
cd torswitch
sudo python3 torswitch.py install
```

`install` checks dependencies and installs the command to `/usr/local/bin/torswitch` with a `/usr/sbin/torswitch` symlink so `sudo torswitch` works with secure `PATH` settings.

**Upgrading from v2.0:** run `sudo torswitch off` with the old version first. An old copy in `/usr/local/bin` takes priority over the `.deb`.

### Debian package

Build the package from the current source:

```bash
sh build_deb.sh
sudo apt install ./torswitch_2.2.2_all.deb
```

Or download the release asset from [GitHub Releases](https://github.com/Ox-abdellah/torswitch/releases/tag/v2.2.2):

```text
https://github.com/Ox-abdellah/torswitch/releases/download/v2.2.2/torswitch_2.2.2_all.deb
```

Package metadata in this release: `Package: torswitch`, `Version: 2.2.2`, `Architecture: all`. Dependencies are `python3, tor, iptables, iproute2, systemd, util-linux`; recommended packages are `obfs4proxy, proxychains4`. The package payload is `/usr/bin/torswitch`; its `prerm` script disables boot protection, runs `torswitch recover`, removes TorSwitch systemd units and reloads systemd on removal.

The `.deb` is a Release asset only and is not tracked in Git.

> **Repository note:** `torswitch_v2.py` is the old v2.0 script kept for history. It is not installed or tested by v2.2.2. Use `torswitch.py` for all current installations.

## Usage

Run commands with `sudo`:

| Command | Description |
|---|---|
| `sudo torswitch on` | Enable Tor routing |
| `sudo torswitch on --country de` | Choose the exit country (reduces anonymity) |
| `sudo torswitch on --bridges bridges.txt` | Use obfs4 bridges, one per line |
| `sudo torswitch off` | Restore the normal network |
| `sudo torswitch` / `status` | Open the live dashboard |
| `sudo torswitch newnym` | Request new circuits (the exit IP may not change) |
| `sudo torswitch rotate -i 60` | Request new circuits every N seconds (minimum 10) |
| `sudo torswitch -p COMMAND` | Run one tool isolated behind Tor |
| `sudo torswitch leaktest` | Exit code 0 = pass, 1 = fail, 2 = inconclusive |
| `sudo torswitch boot enable` / `disable` | Enable or disable protection from system startup |
| `sudo torswitch doctor` | Run the health check and print fix hints |
| `sudo torswitch recover` | Emergency restore |
| `sudo torswitch help` | Show the full built-in help |

Examples:

```bash
# Enable and inspect status
sudo torswitch on
sudo torswitch status

# Restore the normal network
sudo torswitch off

# Emergency restore if the internet stops working
sudo torswitch recover

# Check the protection state
sudo torswitch leaktest
sudo torswitch doctor

# Request a new circuit, or rotate every 60 seconds until Ctrl+C
sudo torswitch newnym
sudo torswitch rotate -i 60

# Run a single TCP tool inside the isolated namespace
sudo torswitch -p nmap -sT -Pn -n -p 80,443 example.com
sudo torswitch -p curl https://check.torproject.org/api/ip
```

### Dashboard keys

Inside the interactive `status` dashboard: `1` changes identity, `2` opens help, `3` recovers (press twice to confirm), `4` toggles auto rotation every N seconds, and `0` or `q` exits while Tor keeps running.

### Bridge files

`--bridges` expects one obfs4 bridge per line, with or without the leading `Bridge`. The format is validated; invalid lines are rejected. Use only bridge lines you are authorised to use:

```text
obfs4 <IP>:<PORT> <40-CHAR-FINGERPRINT> cert=<BASE64-CERT> iat-mode=0
```

### `leaktest` exit codes

- `0`: all listed checks passed.
- `1`: at least one check failed, or TorSwitch is off.
- `2`: no failure was seen, but at least one check was inconclusive.

## States and warnings

| State | Meaning |
|---|---|
| `OFF` | No TorSwitch rules |
| `CONNECTING` | Rules active, Tor not ready |
| `PROTECTED` | All checks in the program pass |
| `UNMONITORED` | Protected rules, watchdog not running |
| `DEGRADED` | Rules or DNS are not as expected |
| `BLOCKED` / `PARTIAL` | Emergency lock complete / incomplete |

Important warnings:

- **`on` failure means you are not protected.** If `on` fails, TorSwitch rolls back the configuration to restore the normal network and prints `YOU ARE NOT PROTECTED` or `Rollback INCOMPLETE`. Run `sudo torswitch recover` if the rollback is incomplete.
- **`DEGRADED` or `PARTIAL` requires attention.** Use `sudo torswitch doctor`, `sudo torswitch status`, and `sudo torswitch recover` as directed by the output.
- **An existing SSH session is cut while Tor is on** because of the kill switch. Do not enable TorSwitch on a remote host without local or out-of-band access.
- **Do not enable `boot` with Docker if you cannot recover locally.** Protected boot will likely lock the network when Docker changes firewall rules.
- **`--country` reduces anonymity** by shrinking the exit pool. TorSwitch prints a warning when it is used.
- **`newnym` and `rotate` may not change the exit IP.** A new circuit does not guarantee a new exit relay.
- **`leaktest` is limited to the checks it lists.** Passing it does not prove that no leak exists in other traffic classes or applications.

## Tests and verification

Run the unit test suite locally:

```bash
python3 -m unittest discover -s tests -v
```

The v2.2.2 security status reported by the project is:

| Check | Result | Environment |
|---|---|---|
| Unit tests | 43 / 43 pass | Mocked system commands |
| Direct UDP, router DNS, TCP | Not sent directly; DNS redirected | Real iptables, isolated namespace, no Tor |
| Failing each `boot-lock` command in turn (214 runs) | 0 probe packets leaked | Same; UDP probe |
| `-p` isolation: direct, raw and packet sockets | All blocked | Real namespace; Tor and proxychains simulated |

**Not tested:** live Tor, real Kali hardware or VM, systemd boot and reboot, `.deb` installation, Docker, VPN. **No independent security audit.**

The GitHub Actions workflow runs on pushes and pull requests. It validates Python syntax, runs the unit tests on Python 3.9 and 3.12, builds the Debian package with `build_deb.sh`, verifies its metadata, payload and `prerm` script, and uploads the package as a workflow artifact. Check the [Actions tab](https://github.com/Ox-abdellah/torswitch/actions) for actual run results.

> **Automated tests are not an independent security audit and are not a full test on a real system with a live Tor connection.** The unit tests replace system commands with mocks. The isolated firewall and namespace checks reported above were run separately without Tor. Treat the experimental status seriously.

## Limits and known risks

- LAN traffic except DNS goes directly, outside Tor.
- Without `-p`, packet-socket tools (`masscan`, `zmap`, `nmap --send-eth`) use your **real IP**.
- Root and processes running as the Tor user can bypass the protection.
- The watchdog reacts to changes within seconds; it does not prevent them. It does not inspect native nftables tables.
- Applications may share Tor circuits, so their activity can be linked.
- Rules are applied one by one, not atomically.
- With Docker, protected boot will likely lock the network.
- If `on` fails, the normal network is restored: you are then **not** protected.
- Hiding your IP does not hide your identity: logins, browser fingerprints and tool signatures still identify you. Use Tor Browser for sensitive browsing.
- `-p` isolates network access for the command, not the rest of the system. TCP only; many Go tools ignore proxychains; raw and UDP traffic fail closed.
- TorSwitch is not a replacement for a hardened operating system, an independent security review, or operational security practices. It does not offer a guarantee or a percentage of safety.

## Uninstall and network restoration

First restore the network and disable boot protection:

```bash
sudo torswitch off
sudo torswitch recover        # use if off is incomplete or the internet is stuck
sudo torswitch boot disable   # stop protection from returning at the next boot
```

For the Debian package, removing it runs the package `prerm` script, which disables boot units, runs `recover`, removes TorSwitch systemd units and reloads systemd:

```bash
sudo apt remove torswitch
```

For a source installation, remove the installed command and units after recovery:

```bash
sudo rm -f /usr/local/bin/torswitch /usr/sbin/torswitch
sudo rm -f /etc/systemd/system/torswitch-watchdog.service \
  /etc/systemd/system/torswitch-lock.service \
  /etc/systemd/system/torswitch-boot.service
sudo systemctl daemon-reload
```

Optional local state cleanup (only after the network is restored and you no longer need the backups or bridge file):

```bash
sudo rm -rf /var/lib/torswitch /run/torswitch.lock
```

If recovery is incomplete, reboot; with boot protection enabled, run `sudo torswitch boot disable` if necessary. `recover` restores the saved firewall/DNS/Tor configuration and stops Tor; if no DNS backup is available it asks NetworkManager to rewrite `/etc/resolv.conf` and, as a last resort, writes temporary public DNS servers with a warning.

## Version and license

- **Version:** `2.2.2` (`VERSION = "2.2.2"` in `torswitch.py`).
- **Release tag:** `v2.2.2`.
- **Debian package:** `torswitch_2.2.2_all.deb` (Release asset only).
- **License:** MIT License, Copyright (c) 2026 Ox-abdellah. See [LICENSE](LICENSE); the license file is preserved unchanged.

## Releases and screenshots

- **All releases:** <https://github.com/Ox-abdellah/torswitch/releases>
- **v2.2.2 release:** <https://github.com/Ox-abdellah/torswitch/releases/tag/v2.2.2>
- **Debian package asset:** <https://github.com/Ox-abdellah/torswitch/releases/download/v2.2.2/torswitch_2.2.2_all.deb>
- **Automatic GitHub source archives:** `Source code (zip)` and `Source code (tar.gz)` on the release page (for example <https://github.com/Ox-abdellah/torswitch/archive/refs/tags/v2.2.2.zip>).

### Screenshots

The dashboard and doctor screenshots use **synthetic Demo data and mocked system commands**; no live Tor connection or host network change is shown. The help screenshots show real CLI output. The test screenshot is a real local run on Windows with a POSIX compatibility shim: system commands are mocked and one POSIX-only permission-bit test is skipped on Windows; Linux CI runs all 43 tests.

#### Live dashboard layout — Demo data

![TorSwitch dashboard in Demo mode](docs/screenshots/01-dashboard-demo.png)

#### `torswitch help` — commands

![TorSwitch help command table](docs/screenshots/02-help-commands.png)

#### `torswitch doctor` — Demo checks

![TorSwitch doctor in Demo mode](docs/screenshots/03-doctor-demo.png)

#### Unit test run — local mocked run

![Local TorSwitch unit test run](docs/screenshots/04-tests.png)

#### `torswitch help` — safety and notes excerpt

![TorSwitch safety and notes help excerpt](docs/screenshots/05-help-safety.png)

## Legal and responsible use

Only scan systems you are authorised to test. TorSwitch is intended for Kali/Debian lab and test systems. You are responsible for complying with the laws and policies that apply to your network and targets. MIT License — see [LICENSE](LICENSE).
