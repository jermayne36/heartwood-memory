"""Regression tests for HTTP listen backlog, capacity refusal accounting, and request-head timeout."""
from __future__ import annotations

import ipaddress
import json
import select
import socket
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib import request

import pytest

import heartwood.recall_service as recall_service
from heartwood.recall_service import (
    BoundedThreadingHTTPServer,
    RecallEngine,
    build_handler,
)


def _write_self_signed_tls_pair(root: Path) -> tuple[Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = root / "tls-cert.pem"
    key_path = root / "tls-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _read_http_status_and_body(sock: socket.socket) -> tuple[int | None, bytes]:
    chunks: list[bytes] = []
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        chunks.append(chunk)
    raw = b"".join(chunks)
    if not raw:
        return None, b""
    head, _, body = raw.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = status_line.split()
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else None
    return status, body


def test_listen_backlog_derived_from_max_workers_before_listen(tmp_path):
    """@positive-control(r1-listen-backlog-derived)
    BoundedThreadingHTTPServer must derive request_queue_size from max_workers
    and apply it before socket.listen() runs in server_activate().
    """
    recorded_backlogs: list[int] = []

    class RecordingServer(BoundedThreadingHTTPServer):
        def server_activate(self) -> None:
            recorded_backlogs.append(self.request_queue_size)
            super().server_activate()

    engine = RecallEngine(
        db_path=tmp_path / "heartwood.db",
        default_tenant="tenant:test",
        dev_models=True,
    )
    handler_cls = build_handler(engine)
    try:
        for workers, expected in ((4, 128), (32, 128), (64, 256)):
            srv = RecordingServer(("127.0.0.1", 0), handler_cls, max_workers=workers)
            try:
                assert srv.request_queue_size == expected
            finally:
                srv.server_close()
        assert recorded_backlogs == [128, 128, 256]
    finally:
        engine.close()


def test_listen_backlog_clamped_to_65535_prevents_overflow(tmp_path):
    """@positive-control(r1-listen-backlog-derived)
    Huge max_workers values must clamp request_queue_size to 65535 so
    socket.listen() never raises OverflowError at startup.
    """
    assert recall_service._listen_backlog_for_workers(16383) == 65532
    assert recall_service._listen_backlog_for_workers(16384) == 65535
    assert recall_service._listen_backlog_for_workers(2**29) == 65535
    assert recall_service._listen_backlog_for_workers(2**31) == 65535

    engine = RecallEngine(
        db_path=tmp_path / "heartwood.db",
        default_tenant="tenant:test",
        dev_models=True,
    )
    try:
        srv = BoundedThreadingHTTPServer(
            ("127.0.0.1", 0),
            build_handler(engine),
            max_workers=2**29,
        )
        try:
            assert srv.request_queue_size == 65535
        finally:
            srv.server_close()
    finally:
        engine.close()


def test_forty_concurrent_connections_on_four_handlers_answered_or_refused_without_resets(
    tmp_path,
):
    """@positive-control(r1-listen-backlog-derived)
    @positive-control(r1-capacity-refusal-logged)
    Forty simultaneous connections against a server with 4 handlers must all
    connect without kernel backlog resets and be either answered or refused and
    counted in refused_total.
    """
    engine = RecallEngine(
        db_path=tmp_path / "heartwood.db",
        default_tenant="tenant:test",
        dev_models=True,
    )
    server = BoundedThreadingHTTPServer(
        ("127.0.0.1", 0),
        build_handler(engine),
        max_workers=4,
    )
    port = server.server_port
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    total_clients = 40
    barrier = threading.Barrier(total_clients)
    connect_errors: list[tuple[str, int | None]] = []
    connect_done = 0
    answered = 0
    refused_clients = 0
    unexpected_errors: list[str] = []
    results_lock = threading.Lock()
    body = json.dumps({"query": "burst", "tenant": "tenant:test"}).encode("utf-8")
    raw_request = (
        f"POST /recall HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii") + body

    def client_worker() -> None:
        nonlocal answered, connect_done, refused_clients
        barrier.wait()
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        except OSError as exc:
            with results_lock:
                connect_errors.append((type(exc).__name__, exc.errno))
                connect_done += 1
            return
        with results_lock:
            connect_done += 1
        try:
            sock.settimeout(10.0)
            try:
                sock.sendall(raw_request)
                status, _ = _read_http_status_and_body(sock)
            except (ConnectionResetError, BrokenPipeError):
                status = None
            with results_lock:
                if status == 200:
                    answered += 1
                elif status is None:
                    refused_clients += 1
                else:
                    unexpected_errors.append(f"unexpected status {status}")
        except Exception as exc:
            with results_lock:
                unexpected_errors.append(f"{type(exc).__name__}: {exc}")
        finally:
            sock.close()

    # Hold the engine lock until all 40 connections are accepted or refused by
    # the server, then release so the occupied slots finish cleanly.
    engine._lock.acquire()
    lock_held = True
    threads = [threading.Thread(target=client_worker, daemon=True) for _ in range(total_clients)]
    try:
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + 5.0
        connect_finished_at: float | None = None
        while time.monotonic() < deadline:
            with results_lock:
                all_connected = connect_done >= total_clients
            if all_connected and connect_finished_at is None:
                connect_finished_at = time.monotonic()
            if server.active_handler_count + getattr(server, "refused_total", 0) >= total_clients:
                break
            if (
                not hasattr(server, "refused_total")
                and connect_finished_at is not None
                and time.monotonic() - connect_finished_at >= 0.2
            ):
                break
            time.sleep(0.01)
        engine._lock.release()
        lock_held = False
        for thread in threads:
            thread.join(timeout=10.0)

        assert not connect_errors, f"kernel listen backlog reset/dropped connections: {connect_errors}"
        assert not unexpected_errors, f"unexpected client errors: {unexpected_errors}"
        assert hasattr(server, "refused_total"), "server must expose refused_total"
        assert answered >= 4, f"expected at least 4 answered handlers, got {answered}"
        assert server.refused_total > 0, "expected capacity refusals above 4 handlers"
        assert answered + server.refused_total == total_clients, (
            f"unaccounted connections: answered={answered} refused_total={server.refused_total}"
        )
        assert refused_clients == server.refused_total, (
            f"client refusals ({refused_clients}) != server refused_total ({server.refused_total})"
        )

        with request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5.0) as resp:
            metrics = json.loads(resp.read().decode("utf-8"))
        assert metrics["refused_total"] == server.refused_total
        assert metrics["refused_at_capacity_total"] == server.refused_total
        assert metrics["max_concurrent_handlers"] == 4
    finally:
        if lock_held:
            engine._lock.release()
        server.shutdown()
        server.server_close()
        engine.close()


def test_thirty_concurrent_connections_within_handler_cap_all_answered(tmp_path):
    """Thirty simultaneous connections against 32 handlers must all succeed with zero resets."""
    engine = RecallEngine(
        db_path=tmp_path / "heartwood.db",
        default_tenant="tenant:test",
        dev_models=True,
    )
    server = BoundedThreadingHTTPServer(
        ("127.0.0.1", 0),
        build_handler(engine),
        max_workers=32,
    )
    port = server.server_port
    threading.Thread(target=server.serve_forever, daemon=True).start()

    barrier = threading.Barrier(30)
    statuses: list[int] = []
    errors: list[str] = []
    lock = threading.Lock()

    def call_health() -> None:
        barrier.wait()
        try:
            with request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5.0) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
                with lock:
                    if payload.get("ok") is True:
                        statuses.append(resp.status)
                    else:
                        errors.append(f"bad payload: {payload}")
        except Exception as exc:
            with lock:
                errors.append(f"{type(exc).__name__}: {exc}")

    try:
        threads = [threading.Thread(target=call_health, daemon=True) for _ in range(30)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10.0)
        assert not errors, f"burst within worker cap hit errors/resets: {errors}"
        assert statuses == [200] * 30
        assert server.refused_total == 0
    finally:
        server.shutdown()
        server.server_close()
        engine.close()


def test_capacity_refusal_counts_logs_rate_limited_and_reports_in_metrics_and_heartbeat(
    tmp_path, capsys
):
    """@positive-control(r1-capacity-refusal-logged)
    Full general pool must refuse non-loopback connections, increment
    refused_total, emit rate-limited sanitized stderr lines without peer IPs,
    expose counts on /metrics, and include refused_total on listener heartbeats.
    """
    engine = RecallEngine(
        db_path=tmp_path / "heartwood.db",
        default_tenant="tenant:test",
        dev_models=True,
    )
    server = BoundedThreadingHTTPServer(
        ("127.0.0.1", 0),
        build_handler(engine),
        max_workers=2,
        refused_log_interval_s=0.25,
    )
    port = server.server_port
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def stalled_recall(index: int) -> None:
        try:
            req = request.Request(
                f"http://127.0.0.1:{port}/recall",
                data=json.dumps({"query": f"q{index}", "tenant": "tenant:test"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            request.urlopen(req, timeout=10.0)
        except Exception:
            pass

    class DummySocket:
        def __init__(self) -> None:
            self.closed = False

        def shutdown(self, how: int) -> None:
            return

        def close(self) -> None:
            self.closed = True

    engine._lock.acquire()
    lock_held = True
    busy_threads = [
        threading.Thread(target=stalled_recall, args=(idx,), daemon=True) for idx in range(2)
    ]
    stop_event = threading.Event()
    try:
        for thread in busy_threads:
            thread.start()
        deadline = time.monotonic() + 3.0
        while server.active_handler_count < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert server.active_handler_count == 2

        # Clear earlier lifecycle logs before triggering refusals.
        capsys.readouterr()

        peer_ip = "203.0.113.42"
        first = DummySocket()
        server.process_request(first, (peer_ip, 50001))
        assert first.closed is True
        assert server.refused_total == 1

        first_stderr = capsys.readouterr().err
        refusal_lines = [
            line for line in first_stderr.splitlines() if "hw-recall connection refused" in line
        ]
        assert len(refusal_lines) == 1, f"expected 1 immediate refusal line, got: {first_stderr!r}"
        assert "category=capacity" in refusal_lines[0]
        assert "active=2/2" in refusal_lines[0]
        assert "refused=1" in refusal_lines[0]
        assert "refused_total=1" in refusal_lines[0]
        assert peer_ip not in first_stderr

        # Three more refusals inside the rate-limit window must increment the
        # counter without emitting extra lines.
        for offset in range(3):
            sock = DummySocket()
            server.process_request(sock, (peer_ip, 50010 + offset))
            assert sock.closed is True
        assert server.refused_total == 4
        suppressed_stderr = capsys.readouterr().err
        assert "hw-recall connection refused" not in suppressed_stderr

        # After the rate-limit interval elapses, the next refusal emits one
        # coalesced line carrying all 4 refusals since the previous line.
        time.sleep(0.3)
        fifth = DummySocket()
        server.process_request(fifth, (peer_ip, 50020))
        assert fifth.closed is True
        assert server.refused_total == 5

        next_stderr = capsys.readouterr().err
        next_lines = [
            line for line in next_stderr.splitlines() if "hw-recall connection refused" in line
        ]
        assert len(next_lines) == 1, f"expected 1 coalesced refusal line, got: {next_stderr!r}"
        assert "active=2/2" in next_lines[0]
        assert "refused=4" in next_lines[0]
        assert "refused_total=5" in next_lines[0]
        assert peer_ip not in next_stderr

        engine._lock.release()
        lock_held = False
        for thread in busy_threads:
            thread.join(timeout=5.0)

        with request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5.0) as resp:
            metrics = json.loads(resp.read().decode("utf-8"))
        assert metrics["refused_total"] == 5
        assert metrics["refused_at_capacity_total"] == 5
        assert metrics["max_concurrent_handlers"] == 2

        capsys.readouterr()
        recall_service._start_listener_watchdog(
            port=port,
            tls=False,
            interval_s=0.04,
            fail_threshold=3,
            fail_window_s=1.0,
            stop_event=stop_event,
            server=server,
        )
        hb_deadline = time.monotonic() + 3.0
        heartbeat_err = ""
        while time.monotonic() < hb_deadline:
            heartbeat_err += capsys.readouterr().err
            if "hw-recall listener heartbeat ok" in heartbeat_err:
                break
            time.sleep(0.03)
        stop_event.set()
        assert "hw-recall listener heartbeat ok" in heartbeat_err
        assert "refused_total=5" in heartbeat_err
    finally:
        stop_event.set()
        if lock_held:
            engine._lock.release()
        for thread in busy_threads:
            thread.join(timeout=5.0)
        server.shutdown()
        server.server_close()
        engine.close()


def test_idle_connection_closed_after_request_line_timeout_and_frees_slot(
    tmp_path, monkeypatch, capsys
):
    """@positive-control(r1-request-line-deadline)
    An idle socket that sends no request line must be closed after the short
    request deadline (well before the per-read connection timeout) and free its
    handler slot; slow-drip partial request lines and slow-drip headers must
    also time out, while a slow body after timely headers keeps the per-read
    connection timeout and still gets 200.
    """
    monkeypatch.setenv("HEARTWOOD_RECALL_REQUEST_LINE_TIMEOUT_S", "0.25")
    monkeypatch.setenv("HEARTWOOD_RECALL_CONNECTION_TIMEOUT_S", "10.0")

    engine = RecallEngine(
        db_path=tmp_path / "heartwood.db",
        default_tenant="tenant:test",
        dev_models=True,
    )
    server = BoundedThreadingHTTPServer(
        ("127.0.0.1", 0),
        build_handler(engine),
        max_workers=1,
    )
    port = server.server_port
    threading.Thread(target=server.serve_forever, daemon=True).start()

    try:
        # 1. Completely silent TCP connection must close well below the 10s connection timeout.
        capsys.readouterr()
        idle = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        try:
            deadline = time.monotonic() + 2.0
            while server.active_handler_count < 1 and time.monotonic() < deadline:
                time.sleep(0.01)
            assert server.active_handler_count == 1

            started = time.monotonic()
            idle.settimeout(2.0)
            try:
                closed = idle.recv(1) == b""
            except TimeoutError:
                closed = False
            except (ConnectionError, OSError):
                closed = True
            elapsed = time.monotonic() - started
            assert closed, "idle connection stayed open past request-line timeout"
            assert elapsed < 2.0, f"idle connection took too long to close: {elapsed:.2f}s"
        finally:
            idle.close()

        slot_deadline = time.monotonic() + 2.0
        while server.active_handler_count > 0 and time.monotonic() < slot_deadline:
            time.sleep(0.01)
        assert server.active_handler_count == 0, "timed-out idle connection did not free its slot"

        stderr = capsys.readouterr().err
        assert "hw-recall connection closed category=timeout" in stderr
        assert "Traceback" not in stderr
        assert "127.0.0.1" not in stderr

        # Subsequent request succeeds on the freed slot.
        with request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2.0) as resp:
            assert json.loads(resp.read().decode("utf-8"))["ok"] is True

        # 2. Slow-drip partial request line without newline must hit the total deadline.
        drip = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        try:
            drip.settimeout(2.0)
            drip_closed = False
            drip_started = time.monotonic()
            for byte in b"GET /health HTTP/1.1":
                try:
                    drip.sendall(bytes([byte]))
                except (BrokenPipeError, ConnectionError, OSError):
                    drip_closed = True
                    break
                time.sleep(0.08)
                if time.monotonic() - drip_started > 1.5:
                    break
            if not drip_closed:
                try:
                    drip_closed = drip.recv(1) == b""
                except TimeoutError:
                    drip_closed = False
                except (ConnectionError, OSError):
                    drip_closed = True
            assert drip_closed, "slow-drip partial request line bypassed request-line deadline"
        finally:
            drip.close()

        slot_deadline = time.monotonic() + 2.0
        while server.active_handler_count > 0 and time.monotonic() < slot_deadline:
            time.sleep(0.01)
        assert server.active_handler_count == 0

        # 3. Headers dripping past the request deadline after a timely request
        #    line must close the connection and free its handler slot.
        capsys.readouterr()
        slow_hdr_sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        try:
            slow_hdr_sock.settimeout(2.0)
            slow_hdr_sock.sendall(b"POST /recall HTTP/1.1\r\nX-Slow: ")
            hdr_closed = False
            hdr_started = time.monotonic()
            while time.monotonic() - hdr_started < 1.5:
                rlist, _, _ = select.select([slow_hdr_sock], [], [], 0.08)
                if rlist:
                    try:
                        hdr_closed = slow_hdr_sock.recv(1) == b""
                    except (ConnectionError, OSError):
                        hdr_closed = True
                    if hdr_closed:
                        break
                try:
                    slow_hdr_sock.sendall(b"a")
                except (BrokenPipeError, ConnectionError, OSError):
                    hdr_closed = True
                    break
            if not hdr_closed:
                try:
                    hdr_closed = slow_hdr_sock.recv(1) == b""
                except TimeoutError:
                    hdr_closed = False
                except (ConnectionError, OSError):
                    hdr_closed = True
            assert hdr_closed, "slow-drip headers bypassed request deadline"
        finally:
            slow_hdr_sock.close()

        slot_deadline = time.monotonic() + 2.0
        while server.active_handler_count > 0 and time.monotonic() < slot_deadline:
            time.sleep(0.01)
        assert server.active_handler_count == 0, (
            "timed-out slow-header connection did not free its slot"
        )

        hdr_stderr = capsys.readouterr().err
        assert "hw-recall connection closed category=timeout" in hdr_stderr
        assert "Traceback" not in hdr_stderr
        assert "127.0.0.1" not in hdr_stderr

        # 4. Once the request line and headers arrive in time, a slow body still
        #    uses the per-read connection timeout (10s), not the 0.25s head limit.
        slow_body_sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        try:
            slow_body_sock.settimeout(5.0)
            payload = json.dumps({"query": "after-headers", "tenant": "tenant:test"}).encode("utf-8")
            slow_body_sock.sendall(
                (
                    f"POST /recall HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    "Content-Type: application/json\r\n"
                    f"Content-Length: {len(payload)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
            )
            time.sleep(0.45)
            midpoint = len(payload) // 2
            slow_body_sock.sendall(payload[:midpoint])
            time.sleep(0.15)
            slow_body_sock.sendall(payload[midpoint:])
            status, body = _read_http_status_and_body(slow_body_sock)
            assert status == 200, f"slow body after timely headers failed: {status} {body!r}"
        finally:
            slow_body_sock.close()
    finally:
        server.shutdown()
        server.server_close()
        engine.close()


def test_slow_headers_do_not_starve_real_caller_past_deadline(
    tmp_path, monkeypatch, capsys
):
    """@positive-control(r1-request-line-deadline)
    Two slow-header callers against 2 handlers must be closed once the request
    deadline passes so a real caller is served without waiting for the
    per-read connection timeout.
    """
    monkeypatch.setenv("HEARTWOOD_RECALL_REQUEST_LINE_TIMEOUT_S", "0.3")
    monkeypatch.setenv("HEARTWOOD_RECALL_CONNECTION_TIMEOUT_S", "5.0")
    monkeypatch.setattr(recall_service, "_is_loopback_address", lambda _host: False)

    engine = RecallEngine(
        db_path=tmp_path / "heartwood.db",
        default_tenant="tenant:test",
        dev_models=True,
    )
    server = BoundedThreadingHTTPServer(
        ("127.0.0.1", 0),
        build_handler(engine),
        max_workers=2,
    )
    port = server.server_port
    threading.Thread(target=server.serve_forever, daemon=True).start()

    stop_drip = threading.Event()
    both_connected = threading.Barrier(2)
    head_sent_count = 0
    closed_count = 0
    state_lock = threading.Lock()

    def slow_header_caller() -> None:
        nonlocal head_sent_count, closed_count
        sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        closed = False
        try:
            sock.settimeout(2.0)
            both_connected.wait(timeout=2.0)
            sock.sendall(b"GET /health HTTP/1.1\r\nX-Slow: ")
            with state_lock:
                head_sent_count += 1
            drip_until = time.monotonic() + 3.0
            while not stop_drip.is_set() and time.monotonic() < drip_until:
                rlist, _, _ = select.select([sock], [], [], 0.1)
                if rlist:
                    try:
                        data = sock.recv(1)
                    except (ConnectionError, OSError):
                        closed = True
                        break
                    if data == b"":
                        closed = True
                        break
                try:
                    sock.sendall(b"a")
                except (BrokenPipeError, ConnectionError, OSError):
                    closed = True
                    break
        finally:
            if closed:
                with state_lock:
                    closed_count += 1
            sock.close()

    capsys.readouterr()
    threads = [
        threading.Thread(target=slow_header_caller, daemon=True) for _ in range(2)
    ]
    try:
        for thread in threads:
            thread.start()

        occupy_deadline = time.monotonic() + 2.0
        while time.monotonic() < occupy_deadline:
            with state_lock:
                sent = head_sent_count
            active, cap, _ = server.general_worker_snapshot
            if sent == 2 and active == 2 and cap == 2:
                break
            time.sleep(0.01)
        assert server.general_worker_snapshot[:2] == (2, 2), (
            f"expected 2 slow-header callers occupying 2 handlers, got {server.general_worker_snapshot}"
        )

        started_wait = time.monotonic()
        time.sleep(0.35)
        served_status: int | None = None
        served_payload: dict[str, object] | None = None
        last_error: str | None = None
        serve_deadline = started_wait + 1.5
        while time.monotonic() < serve_deadline:
            try:
                with request.urlopen(
                    f"http://127.0.0.1:{port}/health", timeout=1.0
                ) as resp:
                    served_status = resp.status
                    served_payload = json.loads(resp.read().decode("utf-8"))
                    break
            except Exception as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                time.sleep(0.05)

        assert served_status == 200, (
            f"real caller was starved past slow-header deadline "
            f"(last_error={last_error}, general={server.general_worker_snapshot}, "
            f"refused_total={server.refused_total})"
        )
        assert served_payload is not None and served_payload.get("ok") is True

        for thread in threads:
            thread.join(timeout=1.0)
        assert closed_count == 2, f"expected both slow-header sockets closed, got {closed_count}"

        stderr = capsys.readouterr().err
        assert stderr.count("hw-recall connection closed category=timeout") >= 2
        assert "Traceback" not in stderr
        assert "127.0.0.1" not in stderr
    finally:
        stop_drip.set()
        for thread in threads:
            thread.join(timeout=2.0)
        server.shutdown()
        server.server_close()
        engine.close()


def test_thread_start_failure_logs_peer_free_and_rolls_back_accounting(
    tmp_path, monkeypatch, capsys
):
    """@positive-control(r1-thread-start-sanitized)
    A Thread.start() failure in process_request() must roll back worker
    accounting, release the semaphore, close the socket, and log a peer-free
    category= line instead of leaking the peer address via socketserver's
    default handle_error.
    """
    engine = RecallEngine(
        db_path=tmp_path / "heartwood.db",
        default_tenant="tenant:test",
        dev_models=True,
    )
    server = BoundedThreadingHTTPServer(
        ("127.0.0.1", 0),
        build_handler(engine),
        max_workers=2,
    )
    port = server.server_port
    threading.Thread(target=server.serve_forever, daemon=True).start()

    real_start = threading.Thread.start
    fail_handler_starts = True

    def flaky_start(self: threading.Thread) -> None:
        if fail_handler_starts and self.name == "hw-recall-handler":
            raise RuntimeError("can't start new thread")
        real_start(self)

    class DummySocket:
        def __init__(self) -> None:
            self.closed = False

        def shutdown(self, how: int) -> None:
            return

        def close(self) -> None:
            self.closed = True

    try:
        monkeypatch.setattr(threading.Thread, "start", flaky_start)
        capsys.readouterr()

        live_sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        try:
            live_sock.settimeout(2.0)
            try:
                closed = live_sock.recv(1) == b""
            except (ConnectionError, OSError):
                closed = True
            assert closed, "socket was not closed after Thread.start() failure"
        finally:
            live_sock.close()

        deadline = time.monotonic() + 2.0
        live_stderr = ""
        while time.monotonic() < deadline:
            live_stderr += capsys.readouterr().err
            if "hw-recall connection closed category=thread_start" in live_stderr:
                break
            if "Exception occurred during processing of request" in live_stderr:
                break
            time.sleep(0.02)

        assert "hw-recall connection closed category=thread_start" in live_stderr, (
            f"expected peer-free category=thread_start log, got: {live_stderr!r}"
        )
        assert "Exception occurred during processing of request" not in live_stderr
        assert "Traceback" not in live_stderr
        assert "127.0.0.1" not in live_stderr
        assert server.active_handler_count == 0
        assert server.general_worker_snapshot == (0, 2, 0)

        peer_ip = "203.0.113.99"
        dummy = DummySocket()
        server.process_request(dummy, (peer_ip, 51234))
        assert dummy.closed is True
        direct_stderr = capsys.readouterr().err
        assert "hw-recall connection closed category=thread_start" in direct_stderr
        assert "Traceback" not in direct_stderr
        assert peer_ip not in direct_stderr
        assert server.active_handler_count == 0
        assert server.general_worker_snapshot == (0, 2, 0)

        assert server._worker_sem.acquire(blocking=False)
        assert server._worker_sem.acquire(blocking=False)
        server._worker_sem.release()
        server._worker_sem.release()

        fail_handler_starts = False
        for _ in range(2):
            with request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2.0) as resp:
                assert resp.status == 200
                assert json.loads(resp.read().decode("utf-8"))["ok"] is True
        assert server.general_worker_snapshot == (0, 2, 2)
    finally:
        fail_handler_starts = False
        server.shutdown()
        server.server_close()
        engine.close()


def test_tls_idle_connection_after_handshake_closed_by_request_line_timeout(
    tmp_path, monkeypatch
):
    """A TLS client that completes its handshake and then sends nothing must be
    closed after the request-line timeout and free its slot, while preserving
    the TLS handshake timeout.
    """
    monkeypatch.setenv("HEARTWOOD_RECALL_TLS_HANDSHAKE_TIMEOUT_S", "2.0")
    monkeypatch.setenv("HEARTWOOD_RECALL_REQUEST_LINE_TIMEOUT_S", "0.25")
    monkeypatch.setenv("HEARTWOOD_RECALL_CONNECTION_TIMEOUT_S", "10.0")

    cert_path, key_path = _write_self_signed_tls_pair(tmp_path)
    engine = RecallEngine(
        db_path=tmp_path / "heartwood.db",
        default_tenant="tenant:test",
        dev_models=True,
    )
    server = BoundedThreadingHTTPServer(
        ("127.0.0.1", 0),
        build_handler(engine),
        max_workers=1,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_path), str(key_path))
    server.socket = context.wrap_socket(
        server.socket,
        server_side=True,
        do_handshake_on_connect=False,
    )
    port = server.server_port
    threading.Thread(target=server.serve_forever, daemon=True).start()

    client_ctx = ssl._create_unverified_context()
    try:
        raw = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        tls_sock = client_ctx.wrap_socket(raw, server_hostname="127.0.0.1")
        try:
            deadline = time.monotonic() + 2.0
            while server.active_handler_count < 1 and time.monotonic() < deadline:
                time.sleep(0.01)
            assert server.active_handler_count == 1

            tls_sock.settimeout(2.0)
            started = time.monotonic()
            try:
                closed = tls_sock.recv(1) == b""
            except TimeoutError:
                closed = False
            except (ssl.SSLError, ConnectionError, OSError):
                closed = True
            assert closed, "post-handshake idle TLS connection stayed open past request-line limit"
            assert time.monotonic() - started < 2.0
        finally:
            tls_sock.close()

        slot_deadline = time.monotonic() + 2.0
        while server.active_handler_count > 0 and time.monotonic() < slot_deadline:
            time.sleep(0.01)
        assert server.active_handler_count == 0

        with request.urlopen(
            f"https://127.0.0.1:{port}/health", timeout=2.0, context=client_ctx
        ) as resp:
            assert json.loads(resp.read().decode("utf-8"))["ok"] is True
    finally:
        server.shutdown()
        server.server_close()
        engine.close()


@pytest.mark.parametrize("raw_value", ["0", "-1", "not-a-float"])
def test_request_line_timeout_env_falls_back_to_positive_default(monkeypatch, raw_value):
    """@positive-control(r1-request-line-positive-timeout)
    Zero, negative, and invalid env values must never disable the request-line timeout.
    """
    monkeypatch.setenv("HEARTWOOD_RECALL_REQUEST_LINE_TIMEOUT_S", raw_value)
    assert recall_service._request_line_timeout_s() == recall_service._DEFAULT_REQUEST_LINE_TIMEOUT_S
