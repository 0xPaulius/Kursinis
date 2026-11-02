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

# Windows telemetry gateway (:3500, mTLS) is behind the `endpoints` profile — not up in demo mode.
docker compose --profile anomaly --profile endpoints up -d
SYNTHETIC_TRAFFIC=false docker compose up -d dashboard   # keep demo traffic out of baselines/FPR
docker compose restart alloy-gateway                     # re-reads certs/server/clients.pem
```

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
Atomic Red Team. Needs outbound internet (NAT provides it). Confirm telemetry on the host:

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
  `win_lolbin_network` (T1105) and `win_suspicious_powershell` (T1059.001) inside a test interval.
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
| **T1070.001** (run as **T1685.005**, `wevtutil cl`) | `win_audit_log_cleared` | Security 1102 |
| T1059.001 (encoded / download-cradle tests) | `win_suspicious_powershell` | PowerShell 4104 |
| T1547.001 `.vbs/.jse/.bat` → Startup | `win_startup_persistence` | Sysmon 11 (Run-key tests do **not** fire this) |
| T1087.001 + T1033 | `win_discovery_burst` | ≥4 Sysmon 1 of whoami/net/ipconfig/quser/… in 5 min |
| T1105 (certutil/bitsadmin download) | `win_lolbin_network` | Sysmon 3 to a **non-private** IP only |
| T1110.001 / .003 | `win_failed_logon_*` / `win_password_spray` | ≥5 Security 4625 from one IP — use `lab/kali/attacks.sh` (hydra) |
| T1003.001, T1053.005, T1021.001, T1048 | *(no rule — coverage-gap markers)* | expected silence; show as gaps on the ATT&CK tab |

> The runner executes event-log clearing as **T1685.005** (atomic-red-team relocated it in
> the ATT&CK v19 migration; the `T1070.001` atomics are gone from master) but records the
> ground-truth technique as **T1070.001** to match the detector and `attack_catalog.py`.
> See the `$ExecuteAs` table in `run-atomics.ps1`.

## 5. Host: score it

Copy `C:\lab-results\ground_truth-*.json` and `defender-*.json` (plus `excluded-*.json` and
`attire-*/` for the record) back to the repo, then:

```bash
python lab/collect_ground_truth.py ground_truth.json lab-results/ground_truth-*.json lab-results/defender-*.json
docker compose --profile eval up -d loki-eval
python lab/export_run.py --dataset lab-win --ground-truth ground_truth.json \
    --live-loki http://localhost:3100 --eval-loki http://localhost:3101
cd anomaly-detector
python -m evaluation --loki http://localhost:3101 --results ../eval-results run   --dataset lab-win --run-id atomics
python -m evaluation --results ../eval-results score  --dataset lab-win --run-id atomics
python -m evaluation --results ../eval-results report --dataset lab-win --run-id atomics
```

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

## Notes
- `log_volume_spike` stays silent for 1 h after a detector restart (baseline warm-up) — not a miss.
- Alert cooldown (300 s) does not affect RQ2: scoring uses the pre-cooldown alerts.
- Serving the bundle (step 3) exposes the client key over plain HTTP on the isolated NAT —
  fine for a lab; stop the server once provisioning is done.
