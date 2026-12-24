import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import time

import requests

root = pathlib.Path(__file__).resolve().parents[1]
d = pathlib.Path(tempfile.mkdtemp(prefix="cs2-net-"))
port = os.getenv("CYBERSHARK_SMOKE_PORT", "8094")
base = "http://127.0.0.1:" + port
env = dict(
    os.environ,
    CYBERSHARK_SECRETS_DIR=str(d / "secrets"),
    CYBERSHARK_EVENTS_PATH=str(d / "events.jsonl"),
    DATABASE_URL="sqlite:///" + str(d / "server.db"),
    CYBERSHARK_BACKEND_PORT=port,
    CYBERSHARK_API_RATE_LIMIT_PER_MIN="0",
    CYBERSHARK_ENV="production",
    CYBERSHARK_SEED_PASSWORD="",
    REDIS_ENABLED="false",
    SYSLOG_ENABLED="false",
    TRIAGE_AUTO_ENABLED="false",
    CYBERSHARK_PUBLIC_SERVER_URL="",
    CYBERSHARK_INSTALLER_BASE_URL="",
    CYBERSHARK_TRUSTED_HOSTS="localhost,127.0.0.1",
    CYBERSHARK_LINUX_LOG_PATHS="[]",
    CYBERSHARK_COLLECT_JOURNAL="false",
    CYBERSHARK_HEARTBEAT_INTERVAL="2",
    OPENSEARCH_ENABLED="false",
    WAZUH_INDEXER_URL="",
    TRIAGE_PROVIDER="off",
)
s = requests.Session()
s.trust_env = False
procs = []
logs = []


def spawn(args, label, extra=None):
    f = open(d / (label + ".log"), "w")
    logs.append(f)
    p = subprocess.Popen(
        [sys.executable, *args],
        cwd=root,
        env=dict(env, **(extra or {})),
        stdout=f,
        stderr=subprocess.STDOUT,
    )
    procs.append(p)
    return p


def wait(check, secs=40):
    deadline = time.time() + secs
    while time.time() < deadline:
        try:
            if check():
                return
        except (requests.RequestException, OSError, sqlite3.Error, KeyError):
            pass
        time.sleep(0.35)
    raise AssertionError("Wait expired; inspect " + str(d))


def ready():
    return s.get(base + "/login", timeout=1, headers={"Accept": "text/html"}).ok


def login():
    pwd = (
        (d / "secrets" / "initial_credentials.txt")
        .read_text()
        .split("password=")[-1]
        .strip()
    )
    r = s.post(
        base + "/api/v1/auth/login",
        json={"identifier": "CSDSADMIN_1011", "password": pwd},
        timeout=5,
    )
    assert r.ok, r.text
    s.headers["Authorization"] = "Bearer " + r.json()["token"]


def search():
    r = s.post(
        base + "/api/v1/logs/search",
        json={"query": "QA2RELIABILITYMARKER", "size": 500},
        timeout=5,
    )
    assert r.ok, r.text
    return r.json()["events"]


def append_files(stage, n=10):
    for local in files:
        with local.open("a") as f:
            for j in range(n):
                f.write(
                    f"QA2RELIABILITYMARKER {stage} {local.parent.name} {local.name} {j}\n"
                )


try:
    server = spawn(["run_local.py"], "receiver1")
    wait(ready)
    login()
    files = []
    for i in range(2):
        folder = d / f"node{i}"
        folder.mkdir()
        inputs = [folder / "auth.log", folder / "web.log"]
        for x in inputs:
            x.touch()
        files.extend(inputs)
        t = s.post(
            base + "/api/v1/forwarders/generate-token",
            json={"targetScope": "local"},
            timeout=5,
        ).json()["enrollmentToken"]
        spawn(
            [
                "-m",
                "cybershark_forwarder.forwarder",
                "--server",
                base,
                "--buffer-dir",
                str(folder / "buffer"),
                "--file",
                str(inputs[0]),
                "--file",
                str(inputs[1]),
            ],
            f"agent{i}",
            {"ENROLLMENT_TOKEN": t},
        )
    append_files("initial")
    wait(lambda: len(search()) >= 40)
    first = search()
    assert len(first) == 40 and len({x["forwarderId"] for x in first}) == 2
    print(
        "Initial: 40 distinct events from 2 independent processes / 4 files", flush=True
    )
    server.terminate()
    server.wait(15)
    append_files("outage")

    def queued():
        count = 0
        for i in range(2):
            with sqlite3.connect(
                d / f"node{i}" / "buffer" / "forwarder_buffer.db"
            ) as db:
                count += db.execute(
                    "select count(*) from event_queue where payload like '%QA2RELIABILITYMARKER%outage%'"
                ).fetchone()[0]
        return count == 40

    wait(queued, 25)
    print(
        "Receiver offline: all 40 additional logs persisted in local spools", flush=True
    )
    server = spawn(["run_local.py"], "receiver2")
    wait(ready)
    login()
    wait(lambda: len(search()) >= 80, 45)
    all_events = search()
    assert len(all_events) == 80 and len({x["id"] for x in all_events}) == 80
    assert len({x["forwarderId"] for x in all_events}) == 2
    print(
        "Receiver restarted: 80/80 unique searchable events, no duplicate IDs",
        flush=True,
    )

    def drained():
        return all(
            sqlite3.connect(d / f"node{i}" / "buffer" / "forwarder_buffer.db")
            .execute("select count(*) from event_queue")
            .fetchone()[0]
            == 0
            for i in range(2)
        )

    wait(drained)
    print("Both local spool queues drained after confirmed delivery", flush=True)

    def confirmed():
        result = s.get(base + "/api/v1/collection-health", timeout=5)
        assert result.ok, result.status_code
        devices = result.json()["devices"]
        return len(devices) == 2 and all(
            sorted(row["received"] for row in node["sources"] if row["kind"] == "log")
            == [20, 20]
            and not node["pending"]
            and not node["blocked"]
            for node in devices
        )

    wait(confirmed, 15)
    print(
        "Confirmed 4 file sources x 20 records, no pending or blocked detection jobs",
        flush=True,
    )
    print("PASS", flush=True)
finally:
    for p in reversed(procs):
        if p.poll() is None:
            p.terminate()
    for p in procs:
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
    for f in logs:
        f.close()
    print("Evidence logs:", d, flush=True)
