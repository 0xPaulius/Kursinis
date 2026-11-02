# Laboratorijos stendas (RQ1–RQ4)

Kontroliuojamas virtualių mašinų stendas su realiomis atakomis ir žinomu etaloniniu
žymėjimu (ground truth). Papildo viešus rinkinius (AIT-LDS) realistiniais, pilnai
valdomais duomenimis. Nereikia keisti kolektoriaus: VM siunčia į tą patį Docker stack'ą.

## VM topologija (libvirt/QEMU, ~30 GB RAM host)

| VM | Paskirtis | RAM | Pastabos |
|----|-----------|-----|----------|
| `collector` | Docker stack (šis repo) | host | `docker compose --profile anomaly --profile endpoints up -d` |
| `win11-lab` | Windows 11 darbo vieta | 4 GB | Sysmon + Alloy agentas (Security/Sysmon/PowerShell) |
| `linux-target` | Linux serveris (taikinys) | 2 GB | sshd + rsyslog TLS + auditd (syslog įskiepis) |
| `kali` | Atakuotojas | 2 GB | hydra, nmap |

Tinklas: libvirt NAT (dažniausiai `192.168.122.0/24`), kolektorius pasiekiamas per
tilto adresą (`192.168.122.1`). Po paruošimo padarykite „clean" momentinę kopiją
(snapshot) kiekvienai VM, kad eksperimentus būtų galima kartoti.

## 1. Sertifikatai (mTLS endpoint'ams + TLS syslog)

```bash
tools/gen-certs.sh ca
tools/gen-certs.sh server 192.168.122.1      # kolektoriaus SAN
tools/gen-certs.sh client win11-lab          # -> certs/clients/win11-lab.{crt,key}, įtraukiamas į šliuzo sąrašą
cp config/syslog-ng/conf.d/tls.conf.example config/syslog-ng/conf.d/tls.conf
docker compose --profile anomaly --profile endpoints up -d
docker compose restart syslog-ng alloy-gateway   # jei stack'as jau veikė
```

Į `win11-lab` nukopijuokite `certs/ca.crt`, `certs/clients/win11-lab.crt` (-> `client.crt`)
ir `.key` (-> `client.key`) į `C:\kursinis-certs`, į `linux-target` — `certs/ca.crt`
(-> `/etc/ssl/certs/kursinis-ca.crt`). Į abi VM nukopijuokite repozitorijos `lab/` ir
`onboarding/` katalogus (kartu, kaip repozitorijoje): VM paruošimas naudoja tuos pačius
diegimo skriptus kaip realūs kompiuteriai (žr. pagrindinio README „Galinių įrenginių prijungimas").

## 2. VM paruošimas

```powershell
# win11-lab (administratorius): onboarding/windows/install.ps1 (Sysmon, audit, Alloy) + Atomic Red Team
powershell -ExecutionPolicy Bypass -File provision.ps1 -Collector 192.168.122.1 -CertDir C:\kursinis-certs
#   RQ4 apkarpytai Sysmon konfigūracijai: pridėkite -Trim
```

```bash
# linux-target (root): sshd + onboarding/linux/setup.sh (rsyslog TLS 6514 + auditd syslog įskiepis)
sudo COLLECTOR=192.168.122.1 CA_FILE=/etc/ssl/certs/kursinis-ca.crt ./linux/provision.sh
```

Patikra: `collector` dashboard (`:8080`) Įrenginių skiltyje turi atsirasti `win11-lab`
ir `linux-target`; Windows įrašai matomi su `{job="windows"}`, Linux auditd įrašai su
`{job="syslog", host="linux-target"} |= "type="`.

## 3. Sintetinio srauto išjungimas

Eksperimento metu dashboard demonstracinis srautas turi būti išjungtas, kad emiterio
šablonai neiškreiptų baseline'ų ir FPR:

```bash
SYNTHETIC_TRAFFIC=false docker compose up -d dashboard
```

## 4. Ataka-laisvas langas (FPR)

Paleiskite 24–48 val. tik gerybinės veiklos, kad išmatuotumėte klaidingai teigiamų dalį.
Prieš pradėdami: užbaikite laukiantį Windows Update perkrovimą ir sustabdykite atnaujinimus
lango laikui (automatinis perkrovimas nutraukia `benign.ps1`), nukopijuokite į VM naujausią
`benign.ps1` ir padarykite VM momentinę kopiją. Lango metu prie VM nesijunkite: nuotolinis
PowerShell su `-EncodedCommand` pats sukelia `win_suspicious_powershell`. Pirma valanda —
statistinio sluoksnio apšilimas, todėl langas 25 val.:

```powershell
powershell -ExecutionPolicy Bypass -File benign.ps1 -DurationSeconds 90000   # win11-lab, iš konsolės
```
```bash
DURATION=90000 ./linux/benign.sh                                             # linux-target
```

Langas neturi atakų intervalų, todėl eksportuojamas pagal laiką (`--start/--end`, žr. 6 sk.).

## 5. Atakos su etaloniniu žymėjimu

```powershell
# win11-lab (administratorius): 1) planas be vykdymo - peržiūrėkite ir užfiksuokite (commit)
powershell -ExecutionPolicy Bypass -File run-atomics.ps1 -OutDir C:\lab-results -PlanOnly
# 2) vertinamas paleidimas; -ExcludeFile: iš anksto nuspręsti netaikytini testai ("<guid>  # priežastis")
powershell -ExecutionPolicy Bypass -File run-atomics.ps1 -OutDir C:\lab-results -ExcludeFile exclude.txt
```

RQ2 protokolas (`run-atomics.ps1`): vienas intervalas = vienas atomic testas
(`-TestGuids`); prerekvizitai parsiunčiami prieš matuojamą langą (+`-SettleMinutes` 10);
4625 / discovery technikos atskiriamos `-BurstGapSeconds` (330 s) pauzėmis, o T1087.001 +
T1033 vykdomos kaip vienas `discovery-phase` scenarijus; T1070.001 — paskutinė. Išvestis:
`ground_truth-*.json`, `defender-*.json` (Defender aptikimai), `excluded-*.json`,
`attire-*/`. Technika, kurios YAML pašalino Defender (pvz. `T1059.001.yaml`), įrašoma į
`excluded-*.json`, o ne tyliai praleidžiama.

Scoringas (`metrics.technique_recall`): alerto epizodas įskaitomas tik jo pradžioje ir tik
vienam intervalui (`[start, end + 5 min]`, uodega nukerpama ties kito to paties host'o
testo pradžia; Kali intervalai, kurių host yra IP, tinka bet kuriam host'ui);
pataikymas — tik tikslus technikos atitikimas (tėvinė technika = „dalinai"); nepataikyti
testai su `prereqs=not_met` arba Defender aptikimu į vardiklį neįeina; mikro/makro recall
su Clopper–Pearson 95 % CI.
```bash
# kali: Linux atakos prieš taikinį
TARGET=192.168.122.50 ./kali/attacks.sh
```

Perkelkite `ground_truth-*.json` ir `defender-*.json` (Windows) bei `ground_truth.jsonl`
(Kali) į kolektorių.

## 6. Etaloninio žymėjimo sujungimas ir vertinimas

```bash
# Vienas ground_truth.json iš visų šaltinių (VM failai -> eval-results/<rinkinys>/raw-<laikas>/)
RAW=eval-results/lab-2022/raw-20261102-150351
python3 lab/collect_ground_truth.py $RAW/ground_truth.json \
    $RAW/ground_truth-*.json $RAW/defender-*.json $RAW/ground_truth.jsonl

# Loki neturi host prievado: eksportas ir atkartojimas vyksta evaluator konteineryje.
# Eksportuokite tik praėjus end + pad (numatyta 30 min).
docker compose --profile eval run --rm -v "$PWD/lab:/lab:ro" --entrypoint python evaluator \
    /lab/export_run.py --dataset lab-2022 --ground-truth /results/lab-2022/raw-20261102-150351/ground_truth.json \
    --live-loki http://loki:3100 --eval-loki http://loki-eval:3100 --results /results --datasets /datasets
# Be atakų langas: vietoj --ground-truth nurodykite --start 2026-11-03T08:00:00Z --end 2026-11-04T09:00:00Z
# (laikas su zona; išvedamas kiekvieno job'o įrašų skaičius ir didžiausia pertrauka)

# Atkartojamas scoringas tuo pačiu Engine kaip gyvai (GIT_SHA įrašomas į run.json)
export GIT_SHA=$(git describe --always --dirty)
docker compose --profile eval run --rm evaluator run    --dataset lab-2022 --run-id lab --step 5   # testai 20–90 s vienas nuo kito
docker compose --profile eval run --rm evaluator score  --dataset lab-2022 --run-id lab
docker compose --profile eval run --rm evaluator report --dataset lab-2022 --run-id lab
```

`score` pateikia precision/recall/F1/FPR kiekvienam sluoksniui, per-technika recall
(RQ2) ir alertų kiekius prieš/po cooldown.

## 7. Išteklių matavimas (RQ4)

Matuokite su sustabdytu `loki-eval` (`docker compose stop loki-eval` — vertinimo Loki nėra
gamybinio stack'o dalis); Loki srautų skaičius skaitomas per `docker exec loki`.

```bash
# Be endpoint'ų
DURATION=1800 OUT=res-base.csv tools/measure_resources.sh
# Su Windows/Sysmon telemetrija (pilna, po to -Trim variantas)
DURATION=1800 OUT=res-sysmon-full.csv tools/measure_resources.sh
```

Palyginkite vidutinį RAM ir Loki srautų skaičių — parodo endpoint telemetrijos kainą
ir ar sistema telpa į <2 GB RAM tikslą.

## Failai

| Failas | Paskirtis |
|--------|-----------|
| `windows/provision.ps1` | Paketas iš `-CertDir` -> `onboarding/windows/install.ps1` (Sysmon, auditpol, Script Block Logging, Alloy mTLS) + Atomic Red Team |
| `../onboarding/windows/config.alloy` | Alloy agentas: Security/Sysmon/PowerShell -> gateway :3500 |
| `windows/run-atomics.ps1` | ATT&CK technikos po vieną testą + ground truth, Defender aptikimai, `-PlanOnly` planas |
| `windows/benign.ps1` | Gerybinė Windows veikla (FPR) |
| `linux/provision.sh` | sshd + `onboarding/linux/setup.sh` (rsyslog TLS 6514 + auditd) taikinyje |
| `linux/benign.sh` | Gerybinė Linux veikla (FPR) |
| `kali/attacks.sh` | hydra/nmap atakos + ground truth |
| `collect_ground_truth.py` | Sujungia ground truth failus, priskiria Defender aptikimus testams |
| `export_run.py` | Gyvo lango eksportas -> loki-eval (atkartojamas scoringas) |
