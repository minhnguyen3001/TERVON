#!/usr/bin/env python3
"""End-to-end smoke test for the TERVON Docker Compose stack (stdlib only, Python 3.12).

Goes through the dashboard (default http://localhost:3000), so the Next proxy and the API's
cross-site check are exercised: starts a demo session (solving the proof-of-work), analyzes
every sample, follows one analysis over Server-Sent Events, and checks that every analysis
succeeded with at least one finding and that no uploaded payload is left in the database.

Run it from the repo root after `docker compose up --build -d --wait`:

    python3 scripts/smoke_test.py [base_url]

Environment overrides (for CI or a stack not started with docker compose here):
  TERVON_SMOKE_URL           base URL (default http://localhost:3000)
  TERVON_SMOKE_PSQL          command printing the analysis_payload row count
  TERVON_SMOKE_ISOLATION     command printing the worker's isolation mode
  TERVON_SMOKE_PS            command listing the stack's containers as JSON lines
  TERVON_SMOKE_CLOSED_PORTS  host ports that must refuse connections (default 8000)
  TERVON_SMOKE_TIMEOUT       overall time budget in seconds (default 300)

It prints only fixed fields (statuses, counts, durations): never cookies or response bodies.
Exit code 0 = PASS, 1 = FAIL.
"""

import hashlib
import http.client
import http.cookiejar
import json
import os
import shlex
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from itertools import count
from typing import Any

PSQL = (
    "docker compose exec -T postgres psql -U tervon -d tervon -tAc "
    "'select count(*) from analysis_payload'"
)
ISOLATION = "docker compose exec -T worker printenv TERVON_ISOLATION_MODE"
PS = "docker compose ps --format json"
# Over the backend cap (10 MB file + 16 KiB multipart slack) by a clear margin.
OVERSIZE_BYTES = 10_000_000 + 64 * 1024
CROSS_SITE_ORIGIN = "https://evil.example"


class SmokeFailure(Exception):
    pass


def solve_pow(token: str, bits: int) -> str:
    """First decimal nonce n with sha256(token + n) starting with `bits` zero bits (the
    backend's verify_pow rule, tervon/core/limits.py)."""
    for n in count():
        digest = hashlib.sha256(f"{token}{n}".encode()).digest()
        if int.from_bytes(digest) >> (256 - bits) == 0:
            return str(n)
    raise AssertionError("unreachable")


def check(condition: bool, message: str) -> None:
    if not condition:
        raise SmokeFailure(message)


class Smoke:
    def __init__(self, base: str, budget_s: float) -> None:
        self.base = base.rstrip("/")
        parts = urllib.parse.urlsplit(self.base)
        self.origin = f"{parts.scheme}://{parts.netloc}"
        self.deadline = time.monotonic() + budget_s
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def left(self) -> float:
        left = self.deadline - time.monotonic()
        check(left > 0, "time budget exhausted")
        return left

    def call(
        self,
        method: str,
        path: str,
        body: Any = None,
        origin: str | None = None,
        timeout: float = 30,
    ) -> tuple[int, Any, bytes]:
        headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if method != "GET":  # a browser sends its Origin on every state-changing request
            headers["Origin"] = origin or self.origin
        req = urllib.request.Request(self.base + path, data, headers, method=method)
        try:
            with self.opener.open(req, timeout=min(timeout, self.left())) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as err:
            with err:
                return err.code, err.headers, err.read()

    def json_call(self, method: str, path: str, body: Any = None, expect: int = 200) -> Any:
        status, _, raw = self.call(method, path, body)
        check(status == expect, f"{method} {path}: status {status}, expected {expect}")
        return json.loads(raw)


def run_command(env_name: str, default: str) -> str:
    cmd = os.environ.get(env_name, default)
    done = subprocess.run(shlex.split(cmd), capture_output=True, text=True, timeout=60)
    check(done.returncode == 0, f"{env_name} command failed with status {done.returncode}")
    return done.stdout.strip()


def wait_healthy(s: Smoke) -> str:
    attempts = 0
    while True:
        attempts += 1
        try:
            status, _, raw = s.call("GET", "/api/v1/health", timeout=5)
            if status == 200 and json.loads(raw).get("status") == "ok":
                return f"healthy after {attempts} attempt(s)"
        except (OSError, ValueError):
            pass
        check(attempts < 60, "API not healthy through the dashboard after 60 attempts")
        time.sleep(min(2.0, s.left()))


def only_dashboard_published(s: Smoke) -> str:
    published = set()
    for line in run_command("TERVON_SMOKE_PS", PS).splitlines():
        container = json.loads(line)
        for pub in container.get("Publishers") or []:
            if pub.get("PublishedPort"):
                published.add((container["Service"], pub["URL"], pub["PublishedPort"]))
    check(published == {("dashboard", "127.0.0.1", 3000)}, f"published ports: {sorted(published)}")
    # The API port is free on a normal host, so it must refuse. (5432 is not probed: another
    # local PostgreSQL may own it; the compose check above covers ours.)
    ports = [int(p) for p in os.environ.get("TERVON_SMOKE_CLOSED_PORTS", "8000").split(",") if p]
    for port in ports:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=2).close()
        except OSError:
            continue
        raise SmokeFailure(f"127.0.0.1:{port} accepts connections; the API must not be published")
    return "only dashboard 127.0.0.1:3000; refused on " + ",".join(map(str, ports))


def no_powered_by(s: Smoke) -> str:
    for path in ("/", "/api/v1/health"):
        status, headers, _ = s.call("GET", path)
        check(status == 200, f"GET {path}: status {status}")
        check(headers.get("x-powered-by") is None, f"GET {path} sends X-Powered-By")
    return "no X-Powered-By on / and /api/v1/health"


def demo_session(s: Smoke) -> str:
    ch = s.json_call("GET", "/api/v1/demo/challenge")
    bits = ch["difficulty_bits"]
    check(isinstance(bits, int) and 8 <= bits <= 28, "challenge difficulty out of range")
    started = time.monotonic()
    nonce = solve_pow(ch["token"], bits)
    solved = time.monotonic() - started
    s.json_call("POST", "/api/v1/demo/session", {"token": ch["token"], "nonce": nonce}, 201)
    check(any(c.name == "tervon_session" for c in s.jar), "no session cookie set")
    return f"{bits}-bit proof-of-work solved in {solved:.1f}s; session cookie set"


def cross_site_refused(s: Smoke) -> str:
    status, _, _ = s.call("POST", "/api/v1/analyses", {"text": "x"}, origin=CROSS_SITE_ORIGIN)
    check(status == 403, f"cross-site POST got status {status}, expected 403")
    return "cross-site POST /api/v1/analyses -> 403"


def oversize_refused(s: Smoke) -> str:
    parts = urllib.parse.urlsplit(s.base)
    conn_cls = (
        http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    )
    conn = conn_cls(parts.netloc, timeout=min(60, s.left()))
    cookie = "; ".join(f"{c.name}={c.value}" for c in s.jar)
    try:
        conn.putrequest("POST", "/api/v1/analyses")
        for name, value in (
            ("Content-Type", "application/json"),
            ("Content-Length", str(OVERSIZE_BYTES)),
            ("Origin", s.origin),
            ("Cookie", cookie),
        ):
            conn.putheader(name, value)
        conn.endheaders()
        chunk = b" " * 65536
        sent = 0
        try:
            while sent < OVERSIZE_BYTES:
                piece = chunk[: OVERSIZE_BYTES - sent]
                conn.send(piece)
                sent += len(piece)
        except OSError:  # refused early and closed: the response is still readable
            pass
        status = conn.getresponse().status
    finally:
        conn.close()
    check(status == 413, f"oversize body got status {status}, expected 413")
    wait_healthy(s)
    return f"{OVERSIZE_BYTES} byte body -> 413; still healthy"


def read_events(s: Smoke, analysis_id: str) -> tuple[int, dict[str, Any]]:
    """Follow the event stream to its `end` event: (progress event count, end data)."""
    req = urllib.request.Request(
        f"{s.base}/api/v1/analyses/{analysis_id}/events", headers={"Accept": "text/event-stream"}
    )
    progress = 0
    event = ""
    with s.opener.open(req, timeout=min(90, s.left())) as resp:
        check(resp.status == 200, f"event stream status {resp.status}")
        for raw in resp:
            line = raw.decode().rstrip("\r\n")
            if line.startswith("event: "):
                event = line[len("event: ") :]
            elif line.startswith("data: "):
                if event == "progress":
                    progress += 1
                elif event == "end":
                    return progress, json.loads(line[len("data: ") :])
            s.left()
    raise SmokeFailure("event stream closed without an end event")


# repo-vulnerable: one secret and one vulnerable line per language, each with file and line.
REPO_VULNERABLE_RULES = {
    "secret.aws_access_key",
    "py.eval_exec",
    "js.eval",
    "java.object_input_stream",
    "c.gets",
    "go.tls_insecure_skip_verify",
}


def analyze_samples(s: Smoke) -> str:
    samples = s.json_call("GET", "/api/v1/samples")
    check(len(samples) > 0, "no samples listed")
    check(all(x.get("synthetic") is True for x in samples), "a sample is not labelled synthetic")
    started = time.monotonic()
    ids = [
        s.json_call("POST", f"/api/v1/samples/{x['id']}/analyze", None, 202)["id"] for x in samples
    ]
    progress, end = read_events(s, ids[0])
    check(progress >= 1, "no progress event arrived over SSE")
    check(end.get("status") == "succeeded", f"SSE end status {end.get('status')}")
    findings = 0
    for sample, analysis_id in zip(samples, ids, strict=True):
        while True:
            a = s.json_call("GET", f"/api/v1/analyses/{analysis_id}")
            if a["status"] in ("succeeded", "failed", "expired"):
                break
            time.sleep(min(0.5, s.left()))
        check(a["error"] != "isolation unavailable", "engine isolation unavailable in the worker")
        check(a["status"] == "succeeded", f"analysis of {a['input_type']} ended {a['status']}")
        engines = {f["engine"] for f in a["findings"]}
        check(len(a["findings"]) >= 1, f"analysis of {a['input_type']} has no findings")
        check(
            "indicator_inventory" in engines and engines <= {"indicator_inventory", "phishing", "codebase"},
            f"unexpected engines {sorted(engines)}",
        )
        # The phishing engine must really run: every email or URL sample but the clean one has
        # a phishing finding, and the clean one gets the "no rule matched" verdict (for
        # repo-clean also: its files were analysed, so never "nothing_analysed").
        if sample["id"] in ("clean-email", "repo-clean"):
            check(a["verdict"] == "no_rule_matched", f"{sample['id']} verdict {a['verdict']}")
        elif a["input_type"] in ("email", "url"):
            check("phishing" in engines, f"no phishing finding for sample {sample['id']}")
        elif a["input_type"] == "repository":  # the codebase engine must really run too
            check(a["verdict"] == "findings", f"{sample['id']} verdict {a['verdict']}")
            rules = {f["rule_id"] for f in a["findings"] if f["engine"] == "codebase"}
            missing = REPO_VULNERABLE_RULES - rules
            check(not missing, f"{sample['id']} is missing {sorted(missing)}")
            located = {
                f["rule_id"]
                for f in a["findings"]
                if f["engine"] == "codebase" and f["file_path"] and f["line_start"]
            }
            check(REPO_VULNERABLE_RULES <= located, f"a {sample['id']} finding has no file or line")
            # Its requirements.txt is inventoried: the summary and one package indicator.
            check("code.dependencies" in rules, f"no dependency summary for {sample['id']}")
            kinds = {i["kind"] for i in a["indicators"]}
            check("package" in kinds, f"no package indicator for {sample['id']}")
        findings += len(a["findings"])
    took = time.monotonic() - started
    return (
        f"{len(ids)} samples succeeded, {findings} findings, {took:.1f}s; "
        f"SSE: {progress} progress event(s) then end"
    )


def worker_strict(s: Smoke) -> str:
    mode = run_command("TERVON_SMOKE_ISOLATION", ISOLATION)
    check(mode == "strict", f"worker isolation mode is {mode!r}, expected 'strict'")
    return "worker isolation mode strict"


def payloads_deleted(s: Smoke) -> str:
    rows = run_command("TERVON_SMOKE_PSQL", PSQL)
    check(rows == "0", f"analysis_payload has {rows!r} rows, expected 0")
    return "analysis_payload is empty"


CHECKS = (
    ("health through dashboard", wait_healthy),
    ("only the dashboard is published", only_dashboard_published),
    ("no x-powered-by", no_powered_by),
    ("demo session", demo_session),
    ("cross-site write refused", cross_site_refused),
    ("oversize body refused", oversize_refused),
    ("worker isolation strict", worker_strict),
    ("analyze every sample", analyze_samples),
    ("payloads deleted", payloads_deleted),
)


def main() -> int:
    base = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("TERVON_SMOKE_URL", "")
    smoke = Smoke(
        base or "http://localhost:3000", float(os.environ.get("TERVON_SMOKE_TIMEOUT", 300))
    )
    started = time.monotonic()
    for name, fn in CHECKS:
        try:
            detail = fn(smoke)
        except SmokeFailure as exc:
            print(f"FAIL {name}: {exc}")
            break
        except Exception as exc:  # connection errors etc.: type only, never bodies
            print(f"FAIL {name}: {type(exc).__name__}")
            break
        print(f"ok   {name}: {detail}")
    else:
        print(f"PASS: {len(CHECKS)} checks in {time.monotonic() - started:.1f}s")
        return 0
    print(f"FAIL after {time.monotonic() - started:.1f}s")
    return 1


if __name__ == "__main__":
    sys.exit(main())
