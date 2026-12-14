# Atomic Red Team quick-start (Windows VM → detector)

English companion to [`README.md`](README.md) (Lithuanian). Goal: run ATT&CK techniques
on a Windows VM with Atomic Red Team and check whether the anomaly detector raises the
matching alerts. Ground truth is one `[start, end]` interval per atomic test, recorded by
`run-atomics.ps1` (Attire logs per test are kept as execution evidence).

The lab tooling (`lab/windows/provision.ps1`, `run-atomics.ps1`) is OS-version-agnostic:
the rules in [`anomaly-detector/windows_rules.py`](../anomaly-detector/windows_rules.py)
read Event IDs from the Security/Sysmon/PowerShell channels, which are identical on
Windows 10 and 11. **Windows 10 Enterprise LTSC** is the lighter choice — no TPM 2.0 /
SecureBoot gate, so no `swtpm`.

## 1. Host: start libvirt + the collector endpoint gateway

```bash
# libvirt (modular daemons) + default NAT → gateway 192.168.122.1 (the collector cert SAN)
sudo systemctl start virtnetworkd.socket virtqemud.socket virtstoraged.socket
sudo virsh net-list --all | grep -q default || \
  sudo virsh net-define /usr/share/libvirt/networks/default.xml
sudo virsh net-start default 2>/dev/null; sudo virsh net-autostart default

# Guest → internet: run again after EVERY host reboot (these rules are not saved). Without them the
# guest resolves names and its telemetry arrives, but nothing reaches the internet (see below).
sudo iptables -I FORWARD -i virbr0 -j ACCEPT
sudo iptables -I FORWARD -o virbr0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
sudo iptables -t nat -C POSTROUTING -s 192.168.122.0/24 ! -d 192.168.122.0/24 -j MASQUERADE 2>/dev/null || \
  sudo iptables -t nat -A POSTROUTING -s 192.168.122.0/24 ! -d 192.168.122.0/24 -j MASQUERADE

# Windows telemetry gateway (:3500, mTLS) is behind the `endpoints` profile — not up in demo mode.
docker compose --profile anomaly --profile endpoints up -d
SYNTHETIC_TRAFFIC=false docker compose up -d dashboard   # keep demo traffic out of baselines/FPR
docker compose restart alloy-gateway                     # re-reads certs/server/clients.pem
```

Why the `iptables` lines: Docker starts at boot, before the libvirt network, and blocks forwarding
for everything except its own networks; libvirt 12 keeps its accept rules in its own nftables
table, which does not undo a drop made elsewhere. Name lookups (dnsmasq on the host) and telemetry
(a published Docker port) still work, so the fault is easy to miss. Seen without root only
indirectly: the rules were added by hand on 2026-11-02, the VM's last recorded connection to a
public address is from 2026-11-03, and every later boot lacked the rules. To look at it directly:
`sudo iptables -S FORWARD | head -5` (expect `-P FORWARD DROP` and no `virbr0` line when broken).
Traffic between two guests (Kali → Windows) stays on the bridge and is not affected.

Certs: a client cert must be in `certs/server/clients.pem`. `certs/clients/win11-lab.{crt,key}`
already exists; otherwise `tools/gen-certs.sh client <name>` then restart `alloy-gateway`.

## 2. Host: create the VM (legacy BIOS, SATA + e1000e → no virtio drivers at install time)

```bash
virt-install --connect qemu:///system --name win10-lab \
  --osinfo win10 --memory 4096 --vcpus 2 \
  --disk path=/var/lib/libvirt/images/win10-lab.qcow2,size=40,bus=sata,format=qcow2 \
  --cdrom "/path/to/windows-ltsc.iso" \
  --network network=default,model=e1000e \
  --graphics spice --video qxl --noautoconsole
virt-manager        # open the console, run Windows Setup (skip product key, create a local admin)
```

> Do **not** pass `--boot bios` — it is rejected; legacy BIOS is already the default for
> `--osinfo win10` (verify with `--dry-run --print-xml`: no `<loader>`/`<nvram>` = BIOS).

## 3. VM: provision telemetry + Atomic Red Team

Get the bundle in. On the host, from the dir holding `kursinis-lab.zip` (repo `lab/windows`
+ `onboarding/windows` + the three certs as `ca.crt`/`client.crt`/`client.key`):

```bash
python3 -m http.server 8099 --bind 192.168.122.1   # lab network only; stop it after step 3
```

In the VM, **PowerShell as Administrator**:

```powershell
Invoke-WebRequest http://192.168.122.1:8099/kursinis-lab.zip -OutFile C:\kursinis-lab.zip
Expand-Archive C:\kursinis-lab.zip -DestinationPath C:\ -Force
Set-ExecutionPolicy Bypass -Scope Process -Force
cd C:\kursinis-lab\lab\windows
.\provision.ps1 -Collector 192.168.122.1 -CertDir C:\kursinis-lab\certs
#   -Trim  → RQ4 trimmed Sysmon config (smaller event volume)
```

Installs Sysmon + audit policy + Script Block Logging (4104) + Alloy (mTLS → gateway) +
Atomic Red Team. Needs outbound internet (NAT provides it once the `iptables` lines of step 1
have been run in this boot). Confirm telemetry on the host:

```bash
docker exec dashboard python -c 'import httpx;print(httpx.get("http://loki:3100/loki/api/v1/query",params={"query":"count_over_time({job=\"windows\"}[5m])"}).text)'
```

`win10-lab` should also appear on the dashboard **Devices** tab.

## 4. VM: run the techniques

```powershell
# Elevated. 1) Plan only: lists every interval/test, runs nothing — commit plan-*.json first
.\run-atomics.ps1 -OutDir C:\lab-results -PlanOnly
# 2) Scored run (default set, or -TechniqueFile list.txt); -ExcludeFile = pre-decided
#    not-applicable tests, one "<guid>  # reason" per line (e.g. tests that need an AD domain)
.\run-atomics.ps1 -OutDir C:\lab-results -ExcludeFile exclude.txt
```

What the runner does, and why (RQ2 protocol):
- **One interval per atomic test** (`-TestGuids`), so per-technique recall is *k/n tests*, not 0/1.
- **Prerequisites first, outside the measured window**, then a `-SettleMinutes` (10) pause:
  prerequisite downloads are `powershell.exe` → GitHub, which would otherwise trigger
  `win_lolbin_network` (T1105) and `win_powershell_download` (T1059.001, T1105) inside a test interval.
- **Burst rules get `-BurstGapSeconds` (330 s) gaps**: the 4625 and discovery rules sum events over
  5 min, so adjacent tests would add up. T1087.001 + T1033 run as one `discovery-phase`
  scenario — `win_discovery_burst` detects a sequence and maps to both techniques.
- **T1070.001 runs last**: clearing the Security log can drop events Alloy has not shipped yet.
- **Defender detections are exported** (`defender-*.json`); a test Defender stopped is
  separated from a detector miss at scoring time.
- **A technique whose YAML Defender quarantined** (on this VM: `T1059.001.yaml` as
  `Trojan:Win32/Cloxer`, at install time) is written to `excluded-*.json` with that reason
  instead of silently vanishing from the run.

Watch detections live (`CHECK_INTERVAL=5` in demo mode → ~10–15 s):

```bash
docker compose logs -f anomaly-detector            # or the Anomalies tab
```

### What fires, and what is silent by design
| Technique (atomic) | Rule → alert | Telemetry |
|---|---|---|
| T1136.001 (`net user /add`) | `win_account_created` | Security 4720 |
| T1136.001 admin step (`net localgroup administrators`) | `win_admin_group_add` | Security 4732 (SID S-1-5-32-544) |
| T1098 (`Rename-LocalUser`) | `win_account_renamed` | Security 4781 |
| **T1070.001** (run as **T1685.005**, `wevtutil cl`) | `win_audit_log_cleared` | Security 1102 |
| T1059.001 (encoded tests) | `win_suspicious_powershell` | PowerShell 4104 |
| T1059.001 + T1105 (download cradles, `Invoke-WebRequest`/`iwr`, `Start-BitsTransfer`) | `win_powershell_download` | PowerShell 4104; one alert per script block |
| T1547.001 `.vbs/.jse/.bat` → Startup | `win_startup_persistence` | Sysmon 11 |
| T1547.001 Run / RunOnce / RunOnceEx / `Policies\Explorer\Run` / Startup path / `BootExecute` | `win_autostart_registry` | Sysmon 13 on the keys named in the ATT&CK T1547.001 description; silent only for writers in admin-only locations pinned in the code (Edge, Defender, per-machine OneDrive setup… from Sigma's main filters); programs in a user's profile get no exception; Winlogon keys (T1547.004) stay silent |
| T1087.001 + T1033 | `win_discovery_burst` | ≥4 Sysmon 1 of whoami/net/ipconfig/quser/… in 5 min |
| T1105 (certutil/bitsadmin download) | `win_lolbin_network` | Sysmon 3 to a **non-private** IP only |
| T1105 (bitsadmin, certutil, certreq, IMEWDBLD… with a URL; replace, expand, esentutl… with a UNC path; `curl -o`; `finger user@host`) | `win_download_tool` | Sysmon 1 command line of the Windows programs LOLBAS lists with a Download function |
| T1110.001 / .003 | `win_failed_logon_*` / `win_password_spray` | ≥5 Security 4625 from one IP — use `lab/kali/attacks.sh` (hydra) |
| T1003.001, T1053.005, T1021.001, T1048 | *(no rule — coverage-gap markers)* | expected silence; show as gaps on the ATT&CK tab |

> The runner executes event-log clearing as **T1685.005** (atomic-red-team relocated it in
> the ATT&CK v19 migration; the `T1070.001` atomics are gone from master) but records the
> ground-truth technique as **T1070.001** to match the detector and `attack_catalog.py`.
> See the `$ExecuteAs` table in `run-atomics.ps1`.

## 5. Host: score it

Copy `C:\lab-results\ground_truth-*.json` and `defender-*.json` (plus `excluded-*.json` and
`attire-*/` for the record) into `eval-results/lab-win/raw-<timestamp>/`, then:

```bash
RAW=eval-results/lab-win/raw-20261102-150351
python3 lab/collect_ground_truth.py $RAW/ground_truth.json $RAW/ground_truth-*.json $RAW/defender-*.json
# Loki has no host port, so the export and the replay run in the evaluator container.
# Export only after end + pad (default 30 min) has passed.
docker compose --profile eval run --rm -v "$PWD/lab:/lab:ro" --entrypoint python evaluator \
    /lab/export_run.py --dataset lab-win --ground-truth /results/lab-win/raw-20261102-150351/ground_truth.json \
    --live-loki http://loki:3100 --eval-loki http://loki-eval:3100 --results /results --datasets /datasets
export GIT_SHA=$(git describe --always --dirty)   # recorded in run.json (the container has no .git)
docker compose --profile eval run --rm evaluator run    --dataset lab-win --run-id atomics --step 5
docker compose --profile eval run --rm evaluator score  --dataset lab-win --run-id atomics
docker compose --profile eval run --rm evaluator report --dataset lab-win --run-id atomics
```

Use `--step 5` (the live demo `CHECK_INTERVAL`) for lab runs: tests are only 20–90 s apart, and
with the default 60 s step an alert's first cycle can fall after the next test has started, so
the episode is credited to the wrong test (seen in the 2026-11-02 run: T1547.001 #7 → #8).

`score` gives precision/recall/F1/FPR per layer, per-technique recall (RQ2), and
alert counts before/after cooldown.

How RQ2 recall is scored (`metrics.technique_recall`):
- An alert **episode** (the same alert repeated on consecutive cycles while its event is in the
  detector's 5-min lookback) counts once, at its first cycle, for **one** interval:
  `[start, end + 5 min]`, with the tail cut at the next test on the same host. Hosts are
  compared case-insensitively without the DNS domain; Kali intervals (host = target IP) match any host.
- A **hit** needs the exact technique (or a sub-technique of it); a parent-technique alert
  (T1110 for a T1110.003 test) is reported as *partial*, not a hit.
- A missed test with `prereqs = not_met` or a Defender detection is *excluded* from the
  denominator (listed per test); a test that was detected always counts.
- Aggregate over techniques with a rule: micro (per test) recall with a Clopper–Pearson 95 % CI,
  and macro (per technique) recall.

## 6. Attack-free window (RQ1 false positives)

Run 25 h of benign activity with no attacks and no operator access; the first hour is the
statistical layer's warm-up. Before starting:
- **Finish Windows Update** (reboot the VM if a restart is pending), then pause updates for the
  window: an automatic restart kills `benign.ps1` mid-window.
- **Copy the current `lab/windows/benign.ps1`** to the VM. Script Block Logging (4104) records the
  whole script, comments included; `anomaly-detector/tests/test_lab_benign.py` checks that it
  raises no alert.
- **Snapshot** the VM so the window can be repeated:
  `virsh --connect qemu:///system snapshot-create-as win10-lab pre-benign`.
- **Host**: keep `SYNTHETIC_TRAFFIC=false`, don't restart containers, keep the host awake with
  `setsid -f systemd-inhibit --what=sleep:idle --why="FPR window" sleep 26h` (`setsid -f` keeps
  the lock after the terminal closes).
- **No operator access** during the window. Remote PowerShell with `-EncodedCommand` is itself a
  `win_suspicious_powershell` alert; use the VM console if you must look.
- **Daytime activity** (the first window, 2026-11-02, was a night with no logons): during working
  hours use the VM from its console like an office PC — browser, documents, file copies, a program
  install or update — and write down what was done and when (UTC). That list goes into the thesis
  as the description of the window. Alerts caused by this activity are false positives too: a
  program that registers itself to start at logon raises `win_autostart_registry` unless the
  writing program sits in an admin-only location on the rule's exception list (Edge, Defender…).
  `benign.ps1` stops every `notepad` process about once a minute, so write documents in another
  editor (WordPad) while it runs.
- **Internet from the VM**: check it before the window — `tnc www.bing.com -Port 443` in PowerShell
  must print `TcpTestSucceeded : True`. In the 2026-11-19 window the name resolved but TCP and ping
  timed out, so browsing, downloads and program installs (most of the daytime activity above) were
  impossible and Edge, Defender and Windows could not fetch updates. The host had been rebooted
  since the last lab run and the `iptables` lines of step 1 had not been run again.

From the VM console, in an elevated PowerShell (note the UTC start time):

```powershell
powershell -ExecutionPolicy Bypass -File C:\kursinis-lab\lab\windows\benign.ps1 -DurationSeconds 90000
```

The window has no ground-truth intervals, so export it by time (`--start/--end` need a time
zone, e.g. `Z`; a bare time would mean UTC in the container but local time on the host):

```bash
docker compose --profile eval run --rm -v "$PWD/lab:/lab:ro" --entrypoint python evaluator \
    /lab/export_run.py --dataset lab-benign --start 2026-11-03T08:00:00Z --end 2026-11-04T09:00:00Z \
    --live-loki http://loki:3100 --eval-loki http://loki-eval:3100 --results /results --datasets /datasets
docker compose --profile eval run --rm evaluator run   --dataset lab-benign --run-id benign --step 5
docker compose --profile eval run --rm evaluator score --dataset lab-benign --run-id benign
```

The export fails if the window ends in the future or holds no rows, and prints each job's row
count and largest gap: a long gap on the `windows` line means the agent stopped, and that stretch
says nothing about false positives. It also fails, before writing anything, when
- `loki-eval` already holds that dataset name: a name is pushed once, because Loki rejects old
  timestamps sent into streams that exist (`entry too far behind`). Give every window its own
  name (`lab-benign` is the 2026-11-02 night, `lab-benign-25h` the 2026-11-19 day,
  `lab-benign-session` the 2026-11-20 interactive session); `--no-push` rewrites only
  `events.jsonl` and `meta.json`;
- the exported row counts per job differ from Loki's own `count_over_time` for the window (rows
  were still arriving, or a response was incomplete): run it again; `--no-verify` skips the check.

Every alert in this window is a false positive: report false alerts per day (after cooldown) and
the per-window FPR per layer. Add `--ml` to `run` to measure the ML layer (RQ3) on the same data.
Measure resources (RQ4, `tools/measure_resources.sh`) during the window, with `loki-eval` stopped.

**Interactive session without the script** (2026-11-20, `lab-benign-session`): when a long window
could not include real work, record a short session separately. Fix the start time before anyone
touches the VM, work from the VM console (browse, download and install a program, edit a
document, lock and unlock), note the end time, and export `[start, end)` by time as above under a
new dataset name. During the session: no remote access to the VM and no `evaluator` runs (each
run raises a `log_volume_spike` on the collector PC). Report the session as what it is — the
2026-11-20 one holds about 5 min of work in a 1 h 42 min export — and expect one
`win_autostart_registry` alert for every installed program that registers itself to start at
logon (there it was the new Teams).

## Notes
- `log_volume_spike` stays silent for 1 h after a detector restart (baseline warm-up) — not a miss.
- Alert cooldown (300 s) does not affect RQ2: scoring uses the pre-cooldown alerts.
- Serving the bundle (step 3) exposes the client key over plain HTTP on the isolated NAT —
  fine for a lab; stop the server once provisioning is done.
