# Network Traffic Analyzer with Explainable Alerts

Computer Networks project 5. Captures packets, groups them into flows, calculates traffic rates,
classifies protocols, and raises alerts for suspicious patterns. Every alert explains which rule
fired and why, and carries the packets that prove it. All detection logic is our own code;
scapy and tcpdump are only used to capture and decode packets.

The dashboard, **Undertow**, is served by the same server: run `python -m analyzer serve` and
open <http://127.0.0.1:5000>. The API is described under [Web API](#web-api).

## Setup (Windows)

```powershell
cd "cnet-project"
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m unittest discover -s tests -t .
```

Live capture on Windows needs [Npcap](https://npcap.com/). Install it without the
"Restrict Npcap driver's access to Administrators only" option and no Administrator terminal is
needed; with that option ticked, run the analyzer as Administrator. The WSL lab source needs
`tcpdump` inside WSL (`sudo apt install tcpdump`).

## Pipeline

```
capture ─► parse ─► flow table ─► classifier ─► rates ─► detectors ─► alert manager ─► SQLite
(pcap / live / WSL tcpdump)                                       (with evidence)
```

| Module | What it does |
|---|---|
| `analyzer/capture.py` | Sources: pcap file, live interface (scapy/Npcap), any pcap pipe, **tcpdump in WSL streamed to Windows**, real-time replay of a pcap |
| `analyzer/packet.py` | Scapy packet to `PacketRecord` (addresses, ports, TCP flags/seq, payload prefix, DNS, ICMP errors) |
| `analyzer/flows.py` | Bidirectional flows plus the TCP state machine; emits `attempt`, `established`, `failed` (refused / timeout / ICMP unreachable) and `ended` events |
| `analyzer/classify.py` | Application protocol from payload signatures (HTTP, TLS, SSH, DNS, QUIC, NTP, MQTT), else from the port, recording which method was used |
| `analyzer/rates.py` | One-second buckets: packets, bytes, per protocol, per host |
| `analyzer/detectors/` | The 3 rules plus the statistical detector (below) |
| `analyzer/alerts.py` | Merges repeated detections into one ongoing alert and stores evidence |
| `analyzer/storage.py` | SQLite writer (WAL mode, so the UI can read while capture runs) |
| `analyzer/engine.py` | Drives everything using packet time, so a replayed pcap behaves like the live capture |
| `analyzer/queries.py` | Read API for the UI: overview, timeseries, flows, alerts, alert evidence, pcap export |
| `analyzer/evaluation.py` | Detection rate, false-positive rate and alert delay against labelled events |
| `analyzer/sweep.py` | Replays one capture under many thresholds |
| `analyzer/synthetic.py` | Crafted labelled pcap for testing before the lab exists |
| `analyzer/live.py` | Capture sessions for the API (WSL lab, this computer, replay, or a file read at full speed): one at a time, in a background thread, publishing status and alert events |
| `analyzer/sweepjobs.py` | Runs one sweep at a time in the background for the Tuning page and saves it to `results/sweeps/` |
| `analyzer/web.py` | Flask JSON API plus the Server-Sent Events stream; also serves the dashboard from `ui/` |

## Detection

Every threshold lives in `analyzer/config.py`. Change one with `--set key=value` or `--config file.json`;
unknown keys are rejected.

| Rule | Fires when (defaults) | Explanation includes |
|---|---|---|
| `connection_burst` | One source makes ≥ 40 new connection attempts, **or** tries ≥ 15 distinct ports on one host, within 5 s | ports tried (as ranges), outcome of each attempt (refused / open / no answer), attempts per second, targets |
| `failed_connections` | ≥ 8 attempts from one source to one host fail within 30 s (SYN refused by RST, no SYN-ACK within 3 s, or ICMP unreachable) | failure reasons, ports, failures per second |
| `high_volume` | A host sends or receives > 5 MB/s or > 5000 packets/s for 3 consecutive seconds | average and peak rate, largest flows with their share, peers |
| `statistical_anomaly` (extension) | A per-host feature is ≥ 4 standard deviations above its EWMA baseline (own history, or network-wide for new hosts) and above a minimum floor | each anomalous feature with value, mean, standard deviation and z-score |

Statistical features, computed per host every 5 s: new connections, failed connections, distinct
destination/port pairs, bytes sent, packets sent. Anomalous intervals are not learned, so an attack
does not become "normal".

Each alert stores: rule, severity, source and destination, first and last time, the measured value
against its threshold, a one-sentence summary, the list of reasons, details as JSON, and up to 100
evidence packets. The evidence packets can be exported to a pcap for Wireshark.

## Commands

```powershell
# analyze a capture (+ optional evaluation against labels)
.venv\Scripts\python -m analyzer analyze --pcap data\capture.pcap --labels data\labels.jsonl

# live capture from this computer (Npcap) or from the WSL lab bridge
.venv\Scripts\python -m analyzer interfaces
.venv\Scripts\python -m analyzer live --iface "Wi-Fi" --duration 120
.venv\Scripts\python -m analyzer wsl --iface labbr --distro Ubuntu-22.04

# inspect results
.venv\Scripts\python -m analyzer show --db results\<run>.db
.venv\Scripts\python -m analyzer alert --db results\<run>.db --id 2
.venv\Scripts\python -m analyzer export --db results\<run>.db --alert 2 --out alert2.pcap

# experiments
.venv\Scripts\python -m analyzer evaluate --db results\<run>.db --labels data\labels.jsonl --json eval.json
.venv\Scripts\python -m analyzer sweep --pcap data\capture.pcap --labels data\labels.jsonl `
    --param rules.connection_burst.max_distinct_ports=5,15,30 --csv sweep.csv

# synthetic labelled traffic for testing; print the effective config
.venv\Scripts\python -m analyzer synth --out data\synthetic.pcap --labels data\synthetic-labels.jsonl
.venv\Scripts\python -m analyzer config --set rules.high_volume.sustain_seconds=5
```

Results go to `results\<name>-<time>.db` unless `--db` is given. An existing results database is
never mixed into unless `--append` is passed.

## Dashboard (Undertow)

Plain HTML, CSS and JavaScript modules in `ui/`, served by Flask with no build step and no
JavaScript dependencies. The charts are hand-built SVG.

Four pages in the top bar, plus detail pages for a run, an alert and a flow.

| Page | What it shows |
|---|---|
| **Home** (`#/`) | What the tool does, totals across every saved run (runs, packets, alerts, runs with labels), how the pipeline works, and the latest runs. A banner links to the Capture page while a capture is running |
| **Capture** (`#/capture`) | Pick a source (WSL lab, this computer, replay a recording, or analyse a file), follow the setup steps, and start. While it runs: packets, throughput, active flows, a per-second chart, top talkers and alerts arriving as they fire. **Analyse a file** reads a saved pcap at full speed with a progress bar, then opens the finished run (scored automatically if a labels file sits next to the pcap) |
| **Archive** (`#/runs`) | Every run: source, time, length, packets, alerts, and whether it has labels |
| **Run** (`#/run/<id>`) | 01 Pulse: traffic chart with labelled attack bands and alert markers. 02 Alerts. 03 What's in it: protocols, flow outcomes, top talkers. 04 Flows: filtering and paging. 05 How we did: rules vs. statistical detection rate, false alarms and delay |
| **Alert** (`#/run/<id>/alert/<n>`) | Why it fired: the measured value against the limit, the numbered reasons, rule details, anomalous features, evidence packets and a pcap download |
| **Two hosts** (`#/run/<id>/pair/<a>/<b>`) | Everything between two machines, like Wireshark's Conversations: a plain-language summary, traffic each way per second (A → B and B → A on one chart, with alert dots), protocols, ports, whether connections got through, the alerts about them, and every connection between them. Pick the hosts on the page, or open it from Top talkers, a flow, an alert, or the Capture page while a capture runs (it refreshes every 3 s while the run is live) |
| **Flow** (`#/run/<id>/flow/<n>`) | Handshake, how the protocol was classified, the direction of the bytes, and every packet |
| **Tuning** (`#/tuning`) | Every detector threshold with a plain explanation. Changed values are kept in the browser and used by the next capture or analysis; each run records the settings it used. A **sweep** replays a labelled capture under one or two settings (up to 60 combinations) and shows detection rate and false alarms as a chart or heatmap; "Use" adopts a combination. When several combinations score the same, the one closest to the current settings is suggested. Sweeps are saved in `results/sweeps/` |

The look is a light, cream "glass" design: frosted panels, soft colour, and small animations
(they switch off if the computer asks for reduced motion). The fonts (Fraunces, Instrument Sans,
JetBrains Mono) load from Google Fonts. Without internet the page falls back to system fonts and
works the same.

## Web API

```powershell
.venv\Scripts\python -m analyzer serve                # http://127.0.0.1:5000/api
.venv\Scripts\python -m analyzer serve --cors         # also allow a UI dev server on another port
```

The server listens on this computer only. It has no login, so do not expose it with `--host`. A
*run* is one results database. The API finds runs under `results\` and `data\` and gives each
one a short id. Every response is JSON, and errors come back as `{"error": "..."}` with status
400 (bad input), 404 (not found) or 409 (not possible right now).

| Endpoint | Returns |
|---|---|
| `GET /api/runs` | All runs, newest first: id, name, source, packets, flows, alerts, labels file, `active` while capturing |
| `GET /api/runs/<run>` | One run, with its capture metadata and the config it ran with |
| `GET /api/runs/<run>/overview?top=` | Totals, duration, protocols, top talkers, flow states, alerts per rule |
| `GET /api/runs/<run>/timeseries?since=&limit=` | Per-second packets, bytes, new flows and per-protocol counts |
| `GET /api/runs/<run>/flows?host=&app=&state=&since=&order=&limit=&offset=` | `{total, flows}`, with `order` one of `last_ts`, `bytes`, `packets` or `first_ts` |
| `GET /api/runs/<run>/flows/<id>?packets=` | One flow and its packets |
| `GET /api/runs/<run>/peers?host=&limit=` | Hosts that exchanged traffic with `host`, busiest first, with conversations, bytes and packets |
| `GET /api/runs/<run>/pair?a=&b=&flows=` | Traffic between two hosts: totals each way, who started the connections, outcomes, protocols, ports, a per-second series for each direction, related alerts and the connections themselves |
| `GET /api/runs/<run>/alerts?rule=&family=&since=&limit=` | Alerts, with `family` either `rule` or `stat` |
| `GET /api/runs/<run>/alerts/<id>` | Summary, reasons, details and evidence packets |
| `GET /api/runs/<run>/alerts/<id>/pcap` | The evidence as a pcap download, for Wireshark |
| `GET /api/runs/<run>/evaluation?family=&labels=` | Detection rate, false-positive rate, delay and per-event results against the labels |
| `GET /api/live` | Live capture state (`idle`, `starting`, `running`, `stopping`, `finished` or `error`) and the latest snapshot |
| `POST /api/live/start` | Start a capture; the body is one of the JSON objects below |
| `POST /api/live/stop` | Stop it; its run stays available like any other |
| `GET /api/live/events` | Server-Sent Events: `status` about once a second, and `alert` whenever an alert opens (`"new": true`) or updates |
| `POST /api/config/check` | Checks `{"set": ["key=value", ...]}`; 200 if every value is allowed, else 400 with the reason |
| `GET /api/captures` | Saved pcap files under the run folders, with their labels file if there is one |
| `GET /api/sweeps` | The running sweep (if any) and every saved sweep |
| `POST /api/sweeps` | Start a sweep: `{"path", "family", "grid": {setting: [values]}, "labels"?, "set"?}` |
| `POST /api/sweeps/cancel`, `GET /api/sweeps/<id>` | Cancel the running sweep; one saved sweep with every combination and its scores |
| `GET /api/config`, `/api/health`, `/api/interfaces`, `/api` | Thresholds, health check, local Npcap interfaces, endpoint list |

Bodies for `POST /api/live/start`:

```json
{"source": "wsl", "iface": "labbr", "distro": "Ubuntu", "duration": 300}
{"source": "local", "iface": "Wi-Fi", "bpf": "not port 22"}
{"source": "replay", "path": "data/experiments/smoke-run1/capture.pcap", "speed": 1, "loop": false}
{"source": "file", "path": "data/experiments/smoke-run1/capture.pcap"}
```

The fields `distro`, `bpf`, `duration`, `speed`, `loop` and `set` are optional. `set` takes
threshold overrides in the same form as `--set`. Only one capture runs at a time; a second start
returns 409. The run's database can already be read while the capture is going on, because flows
are written every few seconds.

**Replay** plays a saved capture back in real time, as if it were live. Use it to build and demo
the UI without the lab. With `speed` above 1 the gaps between packets shrink, so rates rise and
normal clients can look like bursts. Use speed 1 for realistic alerts.

**Evaluation labels:** the API uses the labels file given to `analyze --labels`, or a
`labels.jsonl` found next to the database or one folder below it. For a live capture saved in
`results\`, pass the lab's labels explicitly, e.g.
`?labels=data/experiments/<name>-<time>/labels.jsonl`.

Live demo from the browser: bring the lab up in WSL (`sudo python3 lab/netlab.py up`), start a
`wsl` capture on `labbr` through the API, run the scenario with `--live`, then stop the capture.

## The lab (WSL): generating labelled traffic

Everything in `lab/` is plain Python 3.10+ (standard library only). Edit the scripts on Windows
and run them from a WSL terminal. One-time setup inside WSL:

```bash
sudo apt update && sudo apt install -y iproute2 tcpdump iptables
cd /mnt/c/path/to/cnet-project        # the project folder, as seen from WSL
```

```
            labbr (bridge, no IP, no route out)   ◄── tcpdump captures here
   ┌──────────┬──────────┬──────────┬──────────┐
 server     client1    client2    client3    attacker        (network namespaces cn-*)
 10.10.0.2  10.10.0.11 10.10.0.12 10.10.0.13 10.10.0.66
```

| File | Role |
|---|---|
| `lab/netlab.py` | Builds and removes the lab: `sudo python3 lab/netlab.py up / status / down` (`--dry-run` prints the commands) |
| `lab/servers.py` | Server services: HTTP :80 (`/page/<n>`, `/file/<bytes>`), DNS :53 (lab names, else NXDOMAIN), login :2222, UDP sink :9999. Port 23 is closed (RST); port 3389 is firewalled (timeout) |
| `lab/normal.py` | Benign client: DNS lookups (some mistyped), page visits with extra resources, successful logins, occasional large downloads, random pauses. Seeded, so runs repeat |
| `lab/attacks.py` | `port_scan`, `failed_connections`, `brute_force`, `flood`. Each appends its own ground-truth label line |
| `lab/run_experiment.py` | Runs a whole scenario: lab, servers, tcpdump, clients, timed attacks, then saves the results |
| `scenarios/*.json` | Experiment plans (below) |

Run an experiment (in WSL):

```bash
sudo python3 lab/run_experiment.py scenarios/smoke.json          # 90 s check that everything works
python3 lab/run_experiment.py scenarios/mixed.json --dry-run     # validate a scenario, print the plan
```

Results go to `data/experiments/<name>-<time>/`: `capture.pcap`, `labels.jsonl`, `scenario.json`
and `run.json`. The script prints the exact Windows command to analyze them.

For a live demo, the analyzer captures instead of the script. Do it in this order, because the
analyzer needs the lab bridge to exist:

```bash
sudo python3 lab/netlab.py up --rate-mbit 100 --delay-ms 1        # 1. WSL: lab up
```
```powershell
python -m analyzer wsl --iface labbr                               # 2. Windows: start the analyzer
```
```bash
sudo python3 lab/run_experiment.py scenarios/mixed.json --live     # 3. WSL: generate traffic
sudo python3 lab/netlab.py down                                    # 4. WSL: afterwards
```

`--live` reuses the running lab (rebuilding it would cut off the analyzer's capture), runs no
tcpdump of its own, and leaves the lab up. Add `--distro <name>` to the analyzer command if your
lab is not in the default WSL distribution (`wsl -l -v` lists them).

| Scenario | Purpose |
|---|---|
| `smoke` | 90 s sanity check: one scan, refused connections |
| `normal_only` | benign traffic only. Every alert is a false positive |
| `mixed` | one of each attack, 60 s apart: fast scan, refused connections, flood, brute force, timeouts, slow scan |
| `scan_intensity` | the same scan at 2 to 1000 probes/s: where detection starts |
| `flood_intensity` | floods at 1000 to 12000 packets/s against the 5000 packets/s rule |
| `tricky` | hard cases: frequent large legitimate downloads, a slow scan, and a brute force whose TCP connections succeed |

Links are shaped to 100 Mbit/s with 1 ms delay (`network` in the scenario), so downloads and floods
take realistic time. Attacks in one scenario should be at least 35 s apart (the analyzer merges
alerts within its 30 s cooldown); the runner warns otherwise.

## Labels format (for evaluation)

One JSON object per line; times are Unix timestamps or ISO-8601:

```json
{"id": "scan-1", "type": "port_scan", "attacker": "10.0.0.66", "target": "10.0.0.2", "start": 1700000060.0, "end": 1700000061.0}
```

`type` maps to the rule expected to catch it (`evaluation.type_rules`: `port_scan`/`slow_scan`/`connection_burst`
map to `connection_burst`, `failed_connections`/`brute_force` to `failed_connections`, `flood`/`high_volume` to `high_volume`).
The statistical detector is expected to catch every type.

How each metric is calculated:
- **Detection rate:** labelled events that have an alert from the expected rule, involving the attacker or target and active during `[start, end + 10 s]`, divided by all labelled events.
- **Alert delay:** time of the first matching alert minus the event's start.
- **False alarms / precision:** an alert is false if it matches no labelled event of any type.
- **Window FPR:** the capture is cut into 10 s windows. FPR is the share of windows with no labelled activity that contain the start of an alert.

Space labelled events from the same attacker more than 30 s apart. Inside the cooldown, alerts
merge into one, and an event that starts in the middle of an ongoing alert gets no delay value.

## Database tables

`packets` (one row per packet), `flows`, `alerts`, `alert_evidence` (raw bytes plus a one-line
description), `timeseries` (one row per second), `meta` (source, config, totals).

## Known limits

- Classification only looks at the first payload packets. Encrypted protocols are identified only as TLS or QUIC.
- Port reuse within one flow (same 5-tuple) is handled for TCP via SYN sequence numbers. UDP flows simply continue.
- Lab results in WSL use Linux TCP behaviour. Windows retries SYNs differently, which only changes the timeout counts.
- `brute_force` in the lab fails at the application level: its TCP connections succeed, so the
  TCP-level failure rule is not expected to catch it. That is a deliberate finding for the report.
- The synthetic pcap is for testing the code. The report's numbers must come from the real lab traffic.
