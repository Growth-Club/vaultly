"""Cross-read the Rust and Blood event logs using isolated loopback servers."""

import contextlib
import http.client
import json
import os
from pathlib import Path
import re
import resource
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def run(binary, env, *args):
    return subprocess.run(
        [binary, *args], env=env, stdin=subprocess.DEVNULL,
        capture_output=True, timeout=7, check=False,
    )


def setup_errors(binary):
    token = secrets.token_hex(32)
    for env, name in [
        ({}, b"PLATFORM_TOKEN"),
        ({"PLATFORM_TOKEN": ""}, b"PLATFORM_TOKEN"),
        ({"PLATFORM_TOKEN": "CHANGE-ME"}, b"PLATFORM_TOKEN"),
        ({"PLATFORM_TOKEN": "a b"}, b"PLATFORM_TOKEN"),
        ({"PLATFORM_TOKEN": token, "PLATFORM_ADMIN_TOKEN": ""}, b"PLATFORM_ADMIN_TOKEN"),
        ({"PLATFORM_TOKEN": token, "PLATFORM_ADMIN_TOKEN": token}, b"PLATFORM_ADMIN_TOKEN"),
        ({"PLATFORM_TOKEN": token, "PLATFORM_PORT": "65536"}, b"PLATFORM_PORT"),
        ({"PLATFORM_TOKEN": token, "PLATFORM_BIND": "localhost"}, b"PLATFORM_BIND"),
    ]:
        result = run(binary, {"PLATFORM_PORT": "0", **env})
        check(result.returncode == 1 and name in result.stderr, "startup refusal")
        check(token.encode() not in result.stderr + result.stdout, "unsafe startup diagnostic")
    check(run(binary, {}, "unknown").returncode == 2, "unknown command")


@contextlib.contextmanager
def server(binary, directory, loopback="127.0.0.1", *, compare=False, file_limit=None):
    family = socket.AF_INET6 if ":" in loopback else socket.AF_INET
    with socket.socket(family) as probe:
        probe.bind((loopback, 0))
        port = probe.getsockname()[1]
    admin = secrets.token_hex(32)
    viewer = secrets.token_hex(32)
    env = {
        "PLATFORM_BIND": "[::1]" if family == socket.AF_INET6 else loopback,
        "PLATFORM_PORT": str(port),
        "PLATFORM_TOKEN": viewer,
        "PLATFORM_ADMIN_TOKEN": admin,
        "PLATFORM_DATA_DIR": os.fspath(directory),
        "RUST_LOG": "info",
    }

    def call(path, payload=None, status=200):
        conn = http.client.HTTPConnection(loopback, port, timeout=3)
        data = None if payload is None else json.dumps(payload)
        try:
            conn.request("GET" if data is None else "POST", path, body=data, headers={
                "Authorization": "Bearer " + admin,
                "Content-Type": "application/json",
            })
            response = conn.getresponse()
            body = response.read()
            check(status == response.status, f"{path} expected {status}, got {response.status}")
            check(all(t.encode() not in body for t in (viewer, admin)), "unsafe response")
            if status == 200:
                return json.loads(body)
            if status == 500:
                check(re.fullmatch(rb"internal error \(reference [0-9a-f]+-[0-9a-f]+\)", body),
                      "unexpected internal error response")
            return body
        finally:
            conn.close()

    def responses():
        record = "/v1/admin/record"
        batch = "/v1/admin/receipts"
        events = "/v1/admin/events"
        checks = [
            ("GET", "/health", None, None),
            ("HEAD", "/health", None, None),
            ("POST", "/health", None, None),
            ("GET", "/v1/me", None, None),
            ("GET", "/v1/me", viewer, None),
            ("GET", "/v1/me", admin, None),
            ("GET", "/v1/status", viewer, None),
            ("GET", "/unknown", viewer, None),
            ("GET", "/v1/vaults", admin, None),
            ("DELETE", events, admin, None),
            ("GET", events + "?after=1&offset=0", admin, None),
            ("GET", events + "?limit=%31", admin, None),
            ("GET", events + "?offset=", viewer, None),
            ("GET", events + "?limit=2", admin, None),
            ("GET", record, admin, None),
            ("POST", record, None, b""),
            ("POST", record, viewer, b""),
            ("POST", record, admin, b""),
            ("POST", record, admin, b'{"label":42}'),
            ("POST", record, admin, b'{"label":null}'),
            ("POST", record, admin, b'{"label":"a","label":"b"}'),
            ("POST", record, admin, b'{"label":"a\\n"}'),
            ("POST", record, admin, b" " * 65537),
            ("POST", batch, admin, b'{"events":[]}'),
            ("POST", batch, admin, b'{}'),
            ("POST", batch, admin, b'{"events":[]} trailing'),
            ("POST", record, admin, b'{"label":"ok","extra":false}'),
            ("POST", record, admin, b'{"label":"one","\\u006cabel":"two"}'),
            ("POST", record, admin, b'{"label":"\\ud83d\\ude00"}'),
            ("POST", record, admin, b'{"label":"\\ud83d"}'),
            ("POST", record, admin, b'{"label":"\\udc00"}'),
            ("POST", record, admin, b'{"label":"\\u0080"}'),
            ("POST", batch, admin, b'{"events":[{"id":"op_float","ts":10.0,"label":"ok"}]}'),
            ("POST", batch, admin, b'{"events":[{"id":"op_float","ts":1e2,"label":"ok"}]}'),
            ("POST", batch, admin, b'{"events":[{"id":"op_zero1","ts":-0,"label":"ok"}]}'),
            ("POST", batch, admin, b'{"events":[{"id":"op_stamp","ts":9007199254740991,"label":"ok"}]}'),
            ("POST", batch, admin, b'{"events":[{"id":"op_stamp","ts":9007199254740992,"label":"ok"}]}'),
            ("POST", batch, admin, b'{"events":[{"id":"op_label","ts":1,"label":"one","label":"two"}]}'),
            ("POST", batch, admin, b'{"events":[],"events":[{"id":"op_label","ts":2,"label":"ok"}]}'),
            ("POST", batch, admin, b'{"events":[{"id":"op_label","ts":2,"label":"ok","extra":1}]}'),
            ("GET", events + "?after=3", admin, None),
        ]
        names = ("Content-Type", "Allow", "WWW-Authenticate", "Cache-Control", "X-Frame-Options",
                 "Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy")
        results = []
        for method, path, who, body in checks:
            conn = http.client.HTTPConnection(loopback, port, timeout=3)
            try:
                headers = {"Authorization": "Bearer " + who} if who else {}
                conn.request(method, path, body=body, headers=headers)
                response = conn.getresponse()
                data = response.read()
                check(all(t.encode() not in data for t in (viewer, admin)), "unsafe response")
                if data and response.getheader("Content-Type") == "application/json":
                    data = json.loads(data)
                results.append({"status": response.status, "body": data,
                                **{name: response.getheader(name) for name in names}})
            finally:
                conn.close()
        # An unprivileged caller must receive the refusal without first
        # uploading data or being instructed to continue.
        for who, expected in [(None, 401), (viewer, 403)]:
            conn = http.client.HTTPConnection(loopback, port, timeout=3)
            try:
                conn.putrequest("POST", record)
                conn.putheader("Content-Length", "80000")
                conn.putheader("Expect", "100-continue")
                if who:
                    conn.putheader("Authorization", "Bearer " + who)
                conn.endheaders()
                original = conn.sock.makefile("rb")
                with original:
                    line = original.readline(1024)
                    check(line.startswith(f"HTTP/1.1 {expected} ".encode()), "upload admitted before authorization")
            finally:
                conn.close()
        return results

    def limit_writes():
        # Exercise a short write without filling the filesystem. Set the limit
        # only on this child, and deliver EFBIG to its normal error path.
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (file_limit, file_limit))

    with subprocess.Popen([binary], env=env, stdin=subprocess.DEVNULL,
                          preexec_fn=limit_writes if file_limit is not None else None,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            for _ in range(100):
                check(proc.poll() is None, "server stopped before startup")
                try:
                    call("/health")
                    break
                except ConnectionRefusedError:
                    time.sleep(0.05)
            else:
                raise AssertionError("server did not start")
            probe = run(binary, env, "healthcheck")
            check(probe.returncode == 0, f"self healthcheck {loopback} returned {probe.returncode}")
            unspecified = "::" if family == socket.AF_INET6 else "0.0.0.0"
            check(run(binary, {**env, "PLATFORM_BIND": unspecified}, "healthcheck").returncode == 0,
                  "healthcheck for unspecified address")
            yield responses() if compare else call
        finally:
            proc.terminate()
            try:
                out, err = proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            check(all(t.encode() not in out + err for t in (viewer, admin)), "unsafe service log")
            check(proc.returncode == 0, "graceful stop")


def cross_read(writer, reader, directory):
    log = directory / "events.jsonl"
    events = "/v1/admin/events"
    record = "/v1/admin/record"
    receipts = "/v1/admin/receipts"
    sent = {"id": "test_receipt_123", "ts": 42, "label": "finished"}
    with server(writer, directory) as call:
        check(call(events) == [] and not log.exists(), "empty reads stay empty")
        call(record, {"label": "déploy"}, 201)
        check(call(receipts, {"events": [sent, sent]}) == {"recorded": 1, "known": 1},
              "deduplicate a batch")
        first = call(events)
    if os.name == "posix":
        check(log.stat().st_mode & 0o077 == 0, "private event log")
    with log.open("ab") as stream:
        stream.write(b' \r\n{"ts":2,"label":"' + b"x" * 12288)
    with server(reader, directory) as call:
        check(call(events) == first, "read other implementation and ignore torn tail")
        check(call(receipts, {"events": [sent]}) == {"recorded": 0, "known": 1},
              "persisted deduplication")
        call(record, {"label": "recovered"}, 201)
        recovered = call(events)
        check(recovered[:2] == first and recovered[2]["label"] == "recovered", "repair log")
    check(b"xxxx" not in log.read_bytes(), "truncated whole partial record")
    with server(writer, directory) as call:
        check(call(events) == recovered, "reverse read")
        with log.open("ab") as stream:
            stream.write(b'{"ts":\n{"ts":3,"label":"last"}\n')
        check(call(events + "?limit=1") == first[:1], "stop reading when page is full")
        call(events, status=500)
        call(events + "?after=4", status=500)
        call(receipts, {"events": [sent]}, 500)
        log.write_bytes(b'{"ts"')
        call(record, {"label": "new"}, 201)
        check(len(call(events)) == 1, "truncated log without complete events")
        log.unlink()
        log.mkdir()
        call(events, status=500)
        call(record, {"label": "new"}, 500)


def short_write(binary, directory):
    events = "/v1/admin/events"
    record = "/v1/admin/record"
    with server(binary, directory, file_limit=24) as call:
        call(record, {"label": "incomplete"}, 500)
        check(call(events) == [], "partial write exposed as a committed event")
    with server(binary, directory) as call:
        call(record, {"label": "recovered"}, 201)
        check([row["label"] for row in call(events)] == ["recovered"], "short write repair")


def malformed_log(binary, directory):
    events = "/v1/admin/events"
    directory.mkdir()
    log = directory / "events.jsonl"
    with server(binary, directory) as call:
        for index, line in enumerate([
            b'{"ts":1,"label":"a","label":"b"}',
            b'{"ts":1,"ts":2,"label":"a"}',
            b'{"ts":1,"label":"a","sent_id":null,"sent_id":"sent-1234"}',
            b'{"ts":1,"label":"\\ud800"}',
            b'{"ts":-1,"label":"a"}',
            b'{"ts":1.0,"label":"a"}',
            b'{"ts":1}',
            b'{"label":"no time"}',
        ]):
            log.write_bytes(line + b"\n")
            try:
                call(events, status=500)
            except AssertionError as exc:
                raise AssertionError(f"Invalid complete event row {index} was accepted") from exc
        log.write_bytes(b'{"ts":1,"label":"older","other":true}\r\n')
        check(call(events) == [{"id": 1, "ts": 1, "label": "older"}], "unknown event metadata")


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: native-parity.py RUST_BINARY BLOOD_BINARY")
    rust, blood = (Path(arg).resolve(strict=True) for arg in sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="vaultly-native-parity-") as root:
        for index, binary in enumerate((rust, blood)):
            print(f"Checking {binary}", flush=True)
            setup_errors(binary)
            short_write(binary, Path(root) / f"short-{index}")
            malformed_log(binary, Path(root) / f"malformed-{index}")
            if socket.has_ipv6:
                with server(binary, Path(root) / "v6", "::1"):
                    pass
        with server(rust, Path(root) / "http-reference", compare=True) as expected:
            with server(blood, Path(root) / "http-candidate", compare=True) as actual:
                differences = [f"#{i} {name}" for i, (a, b) in enumerate(zip(expected, actual, strict=True))
                               for name in a if a[name] != b[name]]
                check(not differences, "HTTP responses differ in " + ", ".join(differences))
                print(f"Matched {len(actual)} HTTP responses including headers")
        cross_read(rust, blood, Path(root) / "rust-to-blood")
        cross_read(blood, rust, Path(root) / "blood-to-rust")
    print("Startup, health checks, cross-runtime persistence, tail repair and error checks passed")


if __name__ == "__main__":
    main()
