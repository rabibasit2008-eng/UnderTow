"""Web API: run endpoints, evaluation, evidence download, live sessions (replay source) and the event stream."""

import contextlib
import io
import json
import os
import shutil
import tempfile
import threading
import time
import unittest

from scapy.utils import PcapReader, wrpcap

from analyzer import cli, web
from analyzer.capture import ReplaySource
from analyzer.live import LiveManager
from tests.helpers import T0, frame
from scapy.layers.inet import TCP


def make_project() -> str:
    """A temporary project folder: data/syn.pcap + labels, analyzed into results/syn.db."""
    from analyzer.synthetic import write

    root = tempfile.mkdtemp(prefix="cnet-web-")
    os.makedirs(os.path.join(root, "data"))
    os.makedirs(os.path.join(root, "results"))
    pcap = os.path.join(root, "data", "syn.pcap")
    labels = os.path.join(root, "data", "syn-labels.jsonl")
    write(pcap, labels, seed=3, duration=60, scan_at=15, failed_at=32, failed_gap=0.5, flood_at=None)
    with contextlib.redirect_stdout(io.StringIO()):
        cli.main(["analyze", "--pcap", pcap, "--labels", labels, "--db", os.path.join(root, "results", "syn.db")])
    return root


def read_events(resp, until, timeout: float = 30.0) -> list[dict]:
    """Read SSE events from a streamed test response until `until(events)` is true."""
    events, buf = [], ""
    deadline = time.monotonic() + timeout
    for chunk in resp.response:
        buf += chunk.decode() if isinstance(chunk, bytes) else chunk
        while "\n\n" in buf:
            block, buf = buf.split("\n\n", 1)
            kind = data = None
            for line in block.splitlines():
                if line.startswith("event: "):
                    kind = line[7:]
                elif line.startswith("data: "):
                    data = json.loads(line[6:])
            if kind:
                events.append({"type": kind, "data": data})
            elif block.startswith(":"):
                events.append({"type": "comment", "data": block})
        if until(events) or time.monotonic() > deadline:
            break
    return events


def wait_until(cond, timeout: float = 30.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return True
        time.sleep(0.05)
    return False


class RunEndpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = make_project()
        cls.app = web.create_app(project_dir=cls.root)
        cls.c = cls.app.test_client()
        runs = cls.c.get("/api/runs").get_json()["runs"]
        cls.info = next(r for r in runs if r["path"] == "results/syn.db")
        cls.base = f"/api/runs/{cls.info['id']}"

    @classmethod
    def tearDownClass(cls):
        cls.app.extensions["analyzer"]["live"].shutdown()
        shutil.rmtree(cls.root, ignore_errors=True)

    def get(self, url, status=200):
        r = self.c.get(url)
        self.assertEqual(r.status_code, status, f"{url}: {r.get_data(as_text=True)[:300]}")
        return r.get_json()

    def test_captures_list(self):
        caps = self.get("/api/captures")["captures"]
        self.assertEqual([c["path"] for c in caps], ["data/syn.pcap"])
        self.assertGreater(caps[0]["size"], 0)
        self.assertEqual(caps[0]["labels"], "data/syn-labels.jsonl")

    def test_index_health_config(self):
        self.assertTrue(any("/api/runs" in e for e in self.get("/api")["endpoints"]))
        self.assertEqual(self.get("/api/health")["status"], "ok")
        self.assertEqual(self.get("/api/config")["rules"]["connection_burst"]["max_distinct_ports"], 15)
        self.assertIn("No UI", self.get("/")["message"])

    def test_config_check(self):
        ok = self.c.post("/api/config/check", json={"set": ["statistical.z_threshold=3"]})
        self.assertEqual(ok.status_code, 200, ok.get_data(as_text=True))
        for bad in (["statistical.interval=0"], ["statistical.alpha=2"], ["rules.nope=1"], ["x"]):
            r = self.c.post("/api/config/check", json={"set": bad})
            self.assertEqual(r.status_code, 400, bad)
        self.assertIn("must be > 0", self.c.post("/api/config/check", json={"set": ["statistical.interval=0"]})
                      .get_json()["error"])
        self.assertEqual(self.c.post("/api/config/check", json={"set": "x"}).status_code, 400)
        # a capture or sweep with a value that would hang a detector is refused up front
        self.assertEqual(self.c.post("/api/live/start", json={"source": "file", "path": "data/syn.pcap",
                                                              "set": ["statistical.interval=0"]}).status_code, 400)
        self.assertEqual(self.c.post("/api/sweeps", json={"path": "data/syn.pcap", "family": "stat",
                                                          "grid": {"statistical.interval": [0, 5]}}).status_code, 400)

    def test_run_listing(self):
        r = self.info
        self.assertEqual(r["name"], "syn")
        self.assertEqual(r["labels"], "data/syn-labels.jsonl")
        self.assertFalse(r["active"])
        self.assertGreater(r["packets"], 1000)
        self.assertGreaterEqual(r["alerts"], 2)
        info = self.get(self.base)
        self.assertEqual(info["id"], r["id"])
        self.assertIsInstance(info["meta"]["config"], dict)

    def test_overview_and_timeseries(self):
        ov = self.get(f"{self.base}/overview?top=3")
        self.assertEqual(ov["packets"], self.info["packets"] - ov.get("non_ip", 0) or ov["packets"])
        self.assertLessEqual(len(ov["top_talkers"]), 3)
        self.assertIn("connection_burst", ov["alerts_by_rule"])
        self.assertAlmostEqual(ov["duration"], 60, delta=2)
        ts = self.get(f"{self.base}/timeseries?limit=5")["series"]
        self.assertEqual(len(ts), 5)
        self.assertEqual([s["second"] for s in ts], sorted(s["second"] for s in ts))
        later = self.get(f"{self.base}/timeseries?since={ts[0]['second']}&limit=2")["series"]
        self.assertEqual([s["second"] for s in later], [ts[0]["second"], ts[0]["second"] + 1])

    def test_flows_filters_paging_and_detail(self):
        all_flows = self.get(f"{self.base}/flows?limit=5000")
        self.assertEqual(all_flows["total"], len(all_flows["flows"]))
        page1 = self.get(f"{self.base}/flows?order=first_ts&limit=10")
        page2 = self.get(f"{self.base}/flows?order=first_ts&limit=10&offset=10")
        ids1, ids2 = {f["id"] for f in page1["flows"]}, {f["id"] for f in page2["flows"]}
        self.assertEqual(len(ids1), 10)
        self.assertFalse(ids1 & ids2)
        rejected = self.get(f"{self.base}/flows?state=REJECTED&limit=5000")
        self.assertGreater(rejected["total"], 100)                      # the scan
        self.assertTrue(all(f["state"] == "REJECTED" for f in rejected["flows"]))
        attacker = rejected["flows"][0]["client_ip"]
        by_host = self.get(f"{self.base}/flows?host={attacker}&limit=5000")
        self.assertTrue(all(attacker in (f["client_ip"], f["server_ip"]) for f in by_host["flows"]))
        biggest = self.get(f"{self.base}/flows?order=bytes&limit=2")["flows"]
        self.assertGreaterEqual(biggest[0]["bytes_c2s"] + biggest[0]["bytes_s2c"],
                                biggest[1]["bytes_c2s"] + biggest[1]["bytes_s2c"])
        detail = self.get(f"{self.base}/flows/{biggest[0]['id']}?packets=3")
        self.assertEqual(detail["id"], biggest[0]["id"])
        self.assertEqual(len(detail["packets"]), 3)
        self.assertTrue(all(p["flow_id"] == detail["id"] for p in detail["packets"]))

    def test_peers_and_pair(self):
        rejected = self.get(f"{self.base}/flows?state=REJECTED&limit=1")["flows"][0]
        attacker, target = rejected["client_ip"], rejected["server_ip"]
        peers = self.get(f"{self.base}/peers?host={attacker}")["peers"]
        self.assertIn(target, [p["peer"] for p in peers])
        self.assertNotIn(attacker, [p["peer"] for p in peers])
        self.assertEqual([p["bytes"] for p in peers], sorted((p["bytes"] for p in peers), reverse=True))

        d = self.get(f"{self.base}/pair?a={attacker}&b={target}&flows=5000")
        between = [f for f in self.get(f"{self.base}/flows?host={attacker}&limit=5000")["flows"]
                   if {f["client_ip"], f["server_ip"]} == {attacker, target}]
        self.assertEqual(d["flows"], len(between))
        self.assertEqual(len(d["conversations"]), len(between))
        # each direction adds up to the flow totals, whichever side started the connection
        self.assertEqual(d["bytes_ab"] + d["bytes_ba"], sum(f["bytes_c2s"] + f["bytes_s2c"] for f in between))
        self.assertEqual(d["bytes_ab"], sum(f["bytes_c2s"] if f["client_ip"] == attacker else f["bytes_s2c"] for f in between))
        self.assertEqual(d["started_by_a"] + d["started_by_b"], len(between))
        self.assertGreater(d["states"].get("REJECTED", 0), 100)          # the scan
        self.assertTrue(d["packets_stored"])
        self.assertEqual(sum(r["packets_ab"] + r["packets_ba"] for r in d["series"]), d["packets_ab"] + d["packets_ba"])
        self.assertEqual([r["second"] for r in d["series"]], sorted(r["second"] for r in d["series"]))
        self.assertTrue(any(x["rule"] == "connection_burst" for x in d["alerts"]))
        self.assertTrue(all({x["src"], x["dst"]} <= {attacker, target, None} for x in d["alerts"]))

        swapped = self.get(f"{self.base}/pair?a={target}&b={attacker}")
        self.assertEqual((swapped["bytes_ab"], swapped["bytes_ba"]), (d["bytes_ba"], d["bytes_ab"]))
        self.assertEqual((swapped["started_by_a"], swapped["started_by_b"]), (d["started_by_b"], d["started_by_a"]))

        strangers = self.get(f"{self.base}/pair?a=192.0.2.1&b=192.0.2.2")
        self.assertEqual((strangers["flows"], strangers["series"], strangers["conversations"]), (0, [], []))
        for bad in ("pair?a=1.2.3.4", f"pair?a={attacker}&b={attacker}", "pair?a=a%20b&b=1.2.3.4", "peers"):
            self.assertIn("error", self.get(f"{self.base}/{bad}", status=400))

    def test_alerts_detail_and_pcap(self):
        alerts = self.get(f"{self.base}/alerts")["alerts"]
        self.assertGreaterEqual(len(alerts), 2)
        self.assertEqual({a["family"] for a in self.get(f"{self.base}/alerts?family=stat")["alerts"]}, {"stat"})
        burst = next(a for a in alerts if a["rule"] == "connection_burst")
        detail = self.get(f"{self.base}/alerts/{burst['id']}")
        self.assertIsInstance(detail["reasons"], list)
        self.assertTrue(detail["reasons"])
        self.assertTrue(detail["evidence"])
        self.assertNotIn("raw", detail["evidence"][0])
        r = self.c.get(f"{self.base}/alerts/{burst['id']}/pcap")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.mimetype, "application/vnd.tcpdump.pcap")
        path = os.path.join(self.root, "check.pcap")
        with open(path, "wb") as fh:
            fh.write(r.data)
        with PcapReader(path) as reader:
            pkts = list(reader)
        self.assertEqual(len(pkts), int(r.headers["X-Packet-Count"]))
        self.assertEqual(len(pkts), len(detail["evidence"]))
        self.assertTrue(pkts[0].haslayer(TCP))

    def test_evaluation(self):
        ev = self.get(f"{self.base}/evaluation")
        self.assertEqual(ev["labels_path"], "data/syn-labels.jsonl")
        self.assertEqual({lb["type"] for lb in ev["labels"]}, {"port_scan", "failed_connections"})
        by_family = {res["family"]: res for res in ev["results"]}
        self.assertEqual(by_family["rule"]["detection_rate"], 1.0)
        self.assertEqual(by_family["rule"]["false_alarms"], 0)
        only = self.get(f"{self.base}/evaluation?family=stat")["results"]
        self.assertEqual([res["family"] for res in only], ["stat"])
        chosen = self.get(f"{self.base}/evaluation?labels=data/syn-labels.jsonl")
        self.assertEqual(chosen["labels_path"], "data/syn-labels.jsonl")
        self.get(f"{self.base}/evaluation?labels=../outside.jsonl", 400)
        self.get(f"{self.base}/evaluation?labels=data/syn.pcap", 400)
        self.get(f"{self.base}/evaluation?labels=data/missing.jsonl", 404)

    def test_errors_are_json(self):
        cases = {
            "/api/runs/nope": 404,
            f"{self.base}/flows/999999": 404,
            f"{self.base}/alerts/999999": 404,
            f"{self.base}/alerts/999999/pcap": 404,
            f"{self.base}/flows?limit=0": 400,
            f"{self.base}/flows?limit=abc": 400,
            f"{self.base}/flows?order=sideways": 400,
            f"{self.base}/flows?since=nan": 400,
            f"{self.base}/alerts?family=other": 400,
            f"{self.base}/evaluation?family=x": 400,
            "/api/does-not-exist": 404,
        }
        for url, status in cases.items():
            body = self.get(url, status)
            self.assertIn("error", body, url)
        self.assertEqual(self.c.post("/api/runs").status_code, 405)

    def test_broken_database_and_missing_labels(self):
        bad = os.path.join(self.root, "results", "broken.db")
        with open(bad, "wb") as fh:
            fh.write(b"this is not sqlite" * 100)
        shutil.copy(os.path.join(self.root, "results", "syn.db"), os.path.join(self.root, "results", "copy.db"))
        try:
            runs = {r["name"]: r for r in self.get("/api/runs")["runs"]}
            self.assertIn("error", runs["broken"])
            self.get(f"/api/runs/{runs['broken']['id']}/overview", 409)
            # the copy's meta still names the original labels file, so it is found
            self.assertEqual(runs["copy"]["labels"], "data/syn-labels.jsonl")
        finally:
            os.remove(bad)
            os.remove(os.path.join(self.root, "results", "copy.db"))

    def test_json_never_contains_nan(self):
        text = self.app.json.dumps({"a": float("nan"), "b": [float("inf"), 1.5], "c": {1, 2}, "d": (1,)})
        self.assertEqual(json.loads(text), {"a": None, "b": [None, 1.5], "c": [1, 2], "d": [1]})


class UiAndCors(unittest.TestCase):
    def test_serves_ui_and_spa_routes(self):
        root = tempfile.mkdtemp(prefix="cnet-ui-")
        try:
            ui = os.path.join(root, "ui")
            os.makedirs(os.path.join(ui, "assets"))
            with open(os.path.join(ui, "index.html"), "w") as fh:
                fh.write("<html>dashboard</html>")
            with open(os.path.join(ui, "assets", "app.js"), "w") as fh:
                fh.write("console.log(1)")
            app = web.create_app(project_dir=root, cors=True)
            c = app.test_client()

            def fetch(url):
                with c.get(url) as r:
                    return r.status_code, r.data, r.is_json, r.headers.get("Access-Control-Allow-Origin")

            self.assertIn(b"dashboard", fetch("/")[1])
            self.assertIn(b"console.log", fetch("/assets/app.js")[1])
            self.assertIn(b"dashboard", fetch("/alerts/12")[1])               # client-side route
            status, _, is_json, _ = fetch("/api/nope")
            self.assertEqual((status, is_json), (404, True))
            with open(os.path.join(root, "secret.txt"), "w") as fh:
                fh.write("TOPSECRET")
            for url in ("/../secret.txt", "/%2e%2e/secret.txt", "/..%2fsecret.txt", "/assets/..%2f..%2fsecret.txt"):
                self.assertNotIn(b"TOPSECRET", fetch(url)[1], url)
            self.assertEqual(fetch("/api/health")[3], "*")
            self.assertEqual(c.get("/api/runs").get_json(), {"runs": []})
        finally:
            shutil.rmtree(root, ignore_errors=True)


class Replay(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cnet-replay-")
        self.pcap = os.path.join(self.dir, "three.pcap")
        wrpcap(self.pcap, [frame(T0 + i, "10.0.0.1", "10.0.0.2", TCP(sport=1000 + i, dport=80, flags="S"))
                           for i in (0, 1, 2)])

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_paced_and_restamped(self):
        start = time.time()
        items = list(ReplaySource(self.pcap, speed=4))
        took = time.time() - start
        pkts = [p for p in items if p is not None]
        self.assertEqual(len(pkts), 3)
        self.assertAlmostEqual(took, 0.5, delta=0.25)                     # 2 s of capture at x4
        times = [float(p.time) for p in pkts]
        self.assertAlmostEqual(times[1] - times[0], 0.25, delta=0.05)
        self.assertAlmostEqual(times[0], start, delta=0.5)

    def test_heartbeats_close_and_loop(self):
        src = ReplaySource(self.pcap, speed=1, loop=True)
        seen, beats = [], 0
        for item in src:
            if item is None:
                beats += 1
            else:
                seen.append(float(item.time))
            if len(seen) == 4:
                src.close()
        self.assertEqual(len(seen), 4)                     # 3 + first packet of the second round
        self.assertGreaterEqual(beats, 3)                  # each 1 s gap: a heartbeat after 0.5 s
        self.assertEqual(seen, sorted(seen))
        self.assertAlmostEqual(seen[3] - seen[2], 1.0, delta=0.15)
        with self.assertRaises(ValueError):
            ReplaySource(self.pcap, speed=0)


class LiveSessions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = make_project()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def setUp(self):
        self.app = web.create_app(project_dir=self.root)
        self.live = self.app.extensions["analyzer"]["live"]
        self.c = self.app.test_client()

    def tearDown(self):
        self.live.shutdown()

    def start(self, **body):
        r = self.c.post("/api/live/start", json=body)
        self.assertEqual(r.status_code, 201, r.get_data(as_text=True))
        return r.get_json()

    def test_validation(self):
        before = sorted(os.listdir(os.path.join(self.root, "results")))
        bad = [
            {},
            {"source": "carrier-pigeon"},
            {"source": "wsl"},
            {"source": "wsl", "iface": "lab br"},
            {"source": "wsl", "iface": "labbr", "distro": "Ubuntu; rm -rf /"},
            {"source": "wsl", "iface": "labbr", "duration": 0},
            {"source": "wsl", "iface": "labbr", "duration": "10"},
            {"source": "wsl", "iface": "labbr", "extra": 1},
            {"source": "wsl", "iface": "labbr", "set": ["rules.nope=1"]},
            {"source": "replay", "path": "../outside.pcap"},
            {"source": "replay", "path": "data/syn-labels.jsonl"},
            {"source": "replay", "path": "data/missing.pcap"},
            {"source": "replay", "path": "data/syn.pcap", "speed": -1},
            {"source": "replay", "path": "data/syn.pcap", "loop": "yes"},
        ]
        for body in bad:
            r = self.c.post("/api/live/start", json=body)
            self.assertEqual(r.status_code, 400, f"{body}: {r.get_data(as_text=True)}")
        self.assertEqual(self.c.post("/api/live/start", data="{", content_type="application/json").status_code, 400)
        self.assertEqual(self.c.post("/api/live/start", json=[1]).status_code, 400)
        self.assertEqual(self.c.post("/api/live/stop").status_code, 409)
        self.assertEqual(self.c.get("/api/live").get_json()["state"], "idle")
        self.assertEqual(sorted(os.listdir(os.path.join(self.root, "results"))), before)   # nothing was created

    def test_replay_session_with_event_stream(self):
        stream = self.c.get("/api/live/events", buffered=False)
        self.assertEqual(stream.mimetype, "text/event-stream")
        st = self.start(source="replay", path="data/syn.pcap", speed=20)
        self.assertIn(st["state"], ("starting", "running"))
        # a second capture is refused while this one runs
        self.assertEqual(self.c.post("/api/live/start", json={"source": "replay", "path": "data/syn.pcap"})
                         .status_code, 409)
        # the run is listed as active and its database can be read during the capture
        self.assertTrue(wait_until(lambda: self.live.session.state == "running"))
        runs = {r["id"]: r for r in self.c.get("/api/runs").get_json()["runs"]}
        self.assertTrue(runs[st["run_id"]]["active"])

        def finished(evs):
            return any(e["type"] == "status" and e["data"]["state"] == "finished" for e in evs)
        events = read_events(stream, finished)
        stream.close()
        self.assertTrue(finished(events), [e["type"] for e in events])
        self.assertTrue(wait_until(lambda: not self.live._subscribers, 5))          # stream unsubscribed

        kinds = [e["type"] for e in events]
        self.assertEqual(kinds[0], "status")                                        # current state on connect
        alerts = [e["data"] for e in events if e["type"] == "alert"]
        self.assertTrue(all(a["run_id"] == st["run_id"] for a in alerts))
        self.assertTrue(all(e["data"].get("run_id") == st["run_id"] for e in events[1:] if e["type"] == "status"))
        rules = {a["rule"] for a in alerts if a["new"]}
        self.assertIn("connection_burst", rules)
        self.assertIn("failed_connections", rules)
        running = [e["data"] for e in events if e["type"] == "status" and e["data"]["state"] == "running"]
        self.assertTrue(running and running[-1]["snapshot"]["packets"] > 0)
        self.assertIn("avg_pps", running[-1]["snapshot"]["rates"])

        final = self.c.get("/api/live").get_json()
        self.assertEqual(final["state"], "finished")
        self.assertIsNone(final["error"])
        self.assertEqual(final["snapshot"]["alerts"], len({a["id"] for a in alerts}))
        # the finished run is an ordinary run now
        run = self.c.get(f"/api/runs/{st['run_id']}").get_json()
        self.assertFalse(run["active"])
        self.assertTrue(run["live"])
        self.assertIsNotNone(run["closed_at"])
        self.assertEqual(run["packets"], final["snapshot"]["packets"])
        stored = self.c.get(f"/api/runs/{st['run_id']}/alerts").get_json()["alerts"]
        self.assertEqual(len(stored), final["snapshot"]["alerts"])

    def test_stop_and_restart(self):
        st = self.start(source="replay", path="data/syn.pcap", speed=1, loop=True)
        self.assertTrue(wait_until(lambda: (self.live.session.snapshot or {}).get("packets", 0) > 0))
        r = self.c.post("/api/live/stop")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["state"], "finished")
        self.assertFalse(self.live.running())
        db = self.c.get(f"/api/runs/{st['run_id']}").get_json()
        self.assertIsNotNone(db["closed_at"])
        st2 = self.start(source="replay", path="data/syn.pcap", speed=50, duration=0.5)
        self.assertNotEqual(st2["db"], st["db"])
        self.assertTrue(wait_until(lambda: not self.live.running(), 15))
        self.assertEqual(self.live.status()["state"], "finished")
        self.assertLess(self.live.status()["elapsed"], 5)

    def test_capture_error_is_reported(self):
        st = self.start(source="local", iface="definitely-not-an-interface")
        self.assertTrue(wait_until(lambda: not self.live.running(), 20))
        final = self.c.get("/api/live").get_json()
        self.assertEqual(final["state"], "error")
        self.assertIn("definitely-not-an-interface", final["error"])
        self.assertEqual(final["run_id"], st["run_id"])

    def test_keepalive_and_shutdown_end_the_stream(self):
        old = web.EVENT_KEEPALIVE
        web.EVENT_KEEPALIVE = 0.1
        try:
            stream = self.c.get("/api/live/events", buffered=False)
            events = read_events(stream, lambda evs: any(e["type"] == "comment" for e in evs), timeout=5)
            self.assertTrue(any(e["type"] == "comment" for e in events))
            threading.Timer(0.2, self.live.shutdown).start()
            rest = read_events(stream, lambda evs: False, timeout=5)        # ends when the server shuts down
            self.assertIsInstance(rest, list)
            stream.close()
            self.assertEqual(self.live._subscribers, [])
        finally:
            web.EVENT_KEEPALIVE = old


class FileAnalysis(unittest.TestCase):
    """The "file" source: a saved capture analysed at full speed through the live manager."""

    @classmethod
    def setUpClass(cls):
        cls.root = make_project()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def setUp(self):
        self.app = web.create_app(project_dir=self.root)
        self.live = self.app.extensions["analyzer"]["live"]
        self.c = self.app.test_client()

    def tearDown(self):
        self.live.shutdown()

    def test_matches_offline_analysis_and_finds_labels(self):
        r = self.c.post("/api/live/start", json={"source": "file", "path": "data/syn.pcap"})
        self.assertEqual(r.status_code, 201, r.get_data(as_text=True))
        self.assertEqual(r.get_json()["kind"], "file")
        self.assertTrue(wait_until(lambda: not self.live.running()))
        st = self.c.get("/api/live").get_json()
        self.assertEqual(st["state"], "finished", st)
        self.assertEqual(st["snapshot"]["progress"], 1.0)
        offline = next(x for x in self.c.get("/api/runs").get_json()["runs"] if x["path"] == "results/syn.db")
        run = self.c.get(f"/api/runs/{st['run_id']}").get_json()
        self.assertTrue(run["name"].startswith("syn-"))
        self.assertEqual(run["labels"], "data/syn-labels.jsonl")      # stored in meta: evaluation works
        self.assertFalse(run["live"])
        self.assertEqual((run["packets"], run["flows"], run["alerts"]),
                         (offline["packets"], offline["flows"], offline["alerts"]))
        ev = self.c.get(f"/api/runs/{st['run_id']}/evaluation").get_json()
        self.assertEqual({x["family"] for x in ev["results"]}, {"rule", "stat"})

    def test_overrides_and_validation(self):
        bad = [{"source": "file"}, {"source": "file", "path": "../x.pcap"},
               {"source": "file", "path": "data/syn.pcap", "duration": 5},
               {"source": "file", "path": "data/syn.pcap", "set": ["rules.connection_burst.max_attempts=\"x\""]}]
        for body in bad:
            self.assertEqual(self.c.post("/api/live/start", json=body).status_code, 400, body)
        r = self.c.post("/api/live/start", json={"source": "file", "path": "data/syn.pcap",
                                                 "set": ["rules.connection_burst.enabled=false",
                                                         "rules.failed_connections.enabled=false",
                                                         "statistical.enabled=false"]})
        self.assertEqual(r.status_code, 201, r.get_data(as_text=True))
        self.assertTrue(wait_until(lambda: not self.live.running()))
        st = self.c.get("/api/live").get_json()
        self.assertEqual(st["snapshot"]["alerts"], 0)                 # the detectors really were switched off
        meta = self.c.get(f"/api/runs/{st['run_id']}").get_json()["meta"]
        self.assertFalse(meta["config"]["rules"]["connection_burst"]["enabled"])


class Sweeps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = make_project()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def setUp(self):
        self.app = web.create_app(project_dir=self.root)
        self.sweeps = self.app.extensions["analyzer"]["sweeps"]
        self.c = self.app.test_client()

    def tearDown(self):
        self.sweeps.shutdown()

    def run_sweep(self, **body):
        r = self.c.post("/api/sweeps", json=body)
        self.assertEqual(r.status_code, 201, r.get_data(as_text=True))
        self.assertTrue(wait_until(lambda: not self.sweeps.running(), timeout=120))
        return self.c.get("/api/sweeps").get_json()

    def test_sweep_runs_saves_and_lists(self):
        grid = {"rules.connection_burst.max_distinct_ports": [500, 15, 15],
                "rules.connection_burst.max_attempts": [40, 1000]}
        out = self.run_sweep(path="data/syn.pcap", family="rule", grid=grid)
        job = out["job"]
        self.assertEqual(job["state"], "finished", job)
        self.assertEqual((job["done"], job["total"]), (4, 4))                # duplicates removed, 2 x 2
        doc = self.c.get(f"/api/sweeps/{job['sweep_id']}").get_json()
        self.assertEqual(doc["labels"], "data/syn-labels.jsonl")
        self.assertEqual(doc["grid"]["rules.connection_burst.max_distinct_ports"], [15, 500])
        self.assertEqual(doc["baseline"], {"rules.connection_burst.max_distinct_ports": 15,
                                           "rules.connection_burst.max_attempts": 40})
        self.assertEqual(len(doc["rows"]), 4)
        by = {(r["rules.connection_burst.max_distinct_ports"], r["rules.connection_burst.max_attempts"]): r
              for r in doc["rows"]}
        # the scan is caught at the default limits and missed once both limits are far above it
        self.assertGreater(by[(15, 40)]["detection_rate"], by[(500, 1000)]["detection_rate"])
        self.assertEqual(out["sweeps"][0]["id"], job["sweep_id"])
        self.assertEqual(out["sweeps"][0]["combinations"], 4)
        self.assertEqual(out["sweeps"][0]["best"]["detection_rate"],
                         max(r["detection_rate"] for r in doc["rows"]))
        self.assertTrue(os.path.isfile(os.path.join(self.root, "results", "sweeps", f"{job['sweep_id']}.json")))
        # a fresh server still lists it
        again = web.create_app(project_dir=self.root).test_client().get("/api/sweeps").get_json()
        self.assertEqual(again["sweeps"][0]["id"], job["sweep_id"])
        self.assertIsNone(again["job"])

    def test_validation_and_errors(self):
        saved_before = self.c.get("/api/sweeps").get_json()["sweeps"]
        ok_grid = {"rules.connection_burst.max_attempts": [10, 20]}
        bad = [
            {}, {"path": "data/syn.pcap"}, {"path": "data/syn.pcap", "grid": {}},
            {"path": "data/syn.pcap", "grid": ok_grid, "family": "both"},
            {"path": "data/syn.pcap", "grid": {"capture.evidence_snaplen": [1]}},
            {"path": "data/syn.pcap", "grid": {"rules.high_volume.directions": [1]}},
            {"path": "data/syn.pcap", "grid": {"rules.connection_burst.enabled": [1]}},
            {"path": "data/syn.pcap", "grid": {"rules.connection_burst.nope": [1]}},
            {"path": "data/syn.pcap", "grid": {"rules.connection_burst.max_attempts": [-1]}},
            {"path": "data/syn.pcap", "grid": {"rules.connection_burst.max_attempts": ["10"]}},
            {"path": "data/syn.pcap", "grid": {"rules.connection_burst.max_attempts": list(range(1, 14))}},
            {"path": "data/syn.pcap", "grid": {"rules.connection_burst.max_attempts": list(range(1, 9)),
                                               "rules.connection_burst.window": list(range(1, 9))}},
            {"path": "data/syn.pcap", "grid": {"rules.connection_burst.max_attempts": [1], "rules.connection_burst.window": [1],
                                               "rules.failed_connections.max_failures": [1]}},
            {"path": "data/syn.pcap", "grid": ok_grid, "set": ["rules.nope=1"]},
            {"path": "data/syn.pcap", "grid": ok_grid, "labels": "../../x.jsonl"},
            {"path": "../x.pcap", "grid": ok_grid},
            {"path": "data/syn.pcap", "grid": ok_grid, "extra": 1},
        ]
        for body in bad:
            r = self.c.post("/api/sweeps", json=body)
            self.assertEqual(r.status_code, 400, f"{body}: {r.get_data(as_text=True)}")
        self.assertEqual(self.c.post("/api/sweeps", json={"path": "data/syn.pcap", "grid": ok_grid,
                                                          "labels": "data/none.jsonl"}).status_code, 404)
        self.assertEqual(self.c.post("/api/sweeps/cancel").status_code, 409)
        self.assertEqual(self.c.get("/api/sweeps/nope").status_code, 404)
        self.assertEqual(self.c.get("/api/sweeps/..%5Cx").status_code, 404)
        self.assertEqual(self.c.get("/api/sweeps").get_json(), {"job": None, "sweeps": saved_before})

    def test_one_at_a_time_and_cancel(self):
        grid = {"rules.connection_burst.max_attempts": list(range(10, 130, 10)),
                "rules.connection_burst.window": [1, 2, 3, 4, 5]}
        r = self.c.post("/api/sweeps", json={"path": "data/syn.pcap", "grid": grid})
        self.assertEqual(r.status_code, 201)
        self.assertEqual(self.c.post("/api/sweeps", json={"path": "data/syn.pcap", "grid": grid}).status_code, 409)
        saved_before = len(self.sweeps.list())
        out = self.c.post("/api/sweeps/cancel").get_json()
        self.assertEqual(out["state"], "cancelled")
        self.assertIsNone(out["sweep_id"])
        self.assertEqual(len(self.c.get("/api/sweeps").get_json()["sweeps"]), saved_before)   # nothing saved


class ManagerDirect(unittest.TestCase):
    def test_db_names_never_collide(self):
        root = tempfile.mkdtemp(prefix="cnet-mgr-")
        try:
            from analyzer.live import _db_name
            a = _db_name(os.path.join(root, "r"), "wsl-labbr")
            open(a, "w").close()
            b = _db_name(os.path.join(root, "r"), "wsl-labbr")
            self.assertNotEqual(a, b)
            m = LiveManager(os.path.join(root, "r"), root)
            self.assertEqual(m.status(), {"session": None, "state": "idle"})
        finally:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
