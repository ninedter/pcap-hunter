"""Streaming-subprocess tests for the carve and TLS-extraction stages.

Both stages run a full-file tshark pass over the PCAP. They must iterate
``proc.stdout`` line by line (``subprocess.Popen``) instead of buffering the
whole output in RAM, and a ``threading.Timer`` watchdog must bound their
wall-clock time (``C.CARVE_TIMEOUT_SECONDS`` / ``C.TLS_EXTRACT_TIMEOUT_SECONDS``).
"""

import hashlib
import io
import subprocess
import threading
import time
import tracemalloc
from datetime import UTC
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from app.pipeline import progress
from app.pipeline import tls_certs as tls_mod
from app.pipeline.carve import (
    WRAPPED_CARVE_HEADER,
    CarveError,
    _decode_tshark_file_data,
    carve_http_payloads,
    read_carved,
)
from app.pipeline.progress import JobDeadline

# One valid tab-separated carve line: time, tcp.stream, content_type, content_length, body
CARVE_LINE = "1700000000.0\t3\ttext/html\t5\thello\n"


class FakePipe:
    """Text pipe with the bounded ``readline(size)`` behavior of Popen.stdout."""

    def __init__(self, lines):
        self._lines = iter(lines)
        self._pending = ""

    def readline(self, size=-1):
        if not self._pending:
            try:
                self._pending = next(self._lines)
            except StopIteration:
                return ""
        if size < 0:
            size = len(self._pending)
        chunk, self._pending = self._pending[:size], self._pending[size:]
        return chunk

    def __iter__(self):
        return self

    def __next__(self):
        line = self.readline()
        if not line:
            raise StopIteration
        return line


class FakePopen:
    """Minimal Popen stand-in whose stdout is iterable line by line.

    ``line_delay`` makes stdout a generator that sleeps before yielding each
    line, so a short watchdog timeout deterministically fires mid-stream.
    """

    def __init__(self, lines, line_delay=0.0, exit_code=0):
        self._exit_code = exit_code
        if line_delay:

            def _slow():
                for ln in lines:
                    time.sleep(line_delay)
                    yield ln

            self.stdout = FakePipe(_slow())
        else:
            self.stdout = FakePipe(lines)
        self.stderr = io.StringIO("")
        self.returncode = None
        self.killed = False

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        if self.returncode is None:
            self.returncode = self._exit_code
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9


class FakePhase:
    """PhaseHandle stand-in that records progress and latches should_skip.

    ``skip_after=N`` returns False for the first N ``should_skip()`` calls and
    True afterwards (mirrors the real session-state flag, which stays set).
    """

    def __init__(self, skip_after=None):
        self._skip_after = skip_after
        self._skip_calls = 0
        self.sets = []
        self.done_msgs = []

    def should_skip(self):
        self._skip_calls += 1
        if self._skip_after is None:
            return False
        return self._skip_calls > self._skip_after

    def set(self, pct, msg=""):
        self.sets.append((pct, msg))

    def done(self, msg="Done"):
        self.done_msgs.append(msg)


def _make_der_cert(common_name="evil.example"):
    """Generate a real self-signed DER certificate (production-shape data)."""
    from datetime import datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


# ---------------------------------------------------------------------------
# _decode_tshark_file_data (characterisation + verbatim tshark hex shapes)
# ---------------------------------------------------------------------------


class TestDecodeTsharkFileData:
    """Characterisation tests for tshark http.file_data decoding semantics."""

    def test_bytes_passthrough(self):
        raw = b"\x00\x01\xfe\xff"
        assert _decode_tshark_file_data(raw) is raw

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            # Verbatim tshark 4.x compact hex (ELF magic + ASCII)
            ("7f454c4602010100", b"\x7fELF\x02\x01\x01\x00"),
            # Verbatim tshark colon-separated hex (older tshark / -T fields byte arrays)
            ("4d:5a:90:00:03:00:00:00", b"MZ\x90\x00\x03\x00\x00\x00"),
            # Mixed-case hex
            ("DeAdBeEf", b"\xde\xad\xbe\xef"),
            # Space-separated hex and leading/trailing whitespace
            ("  68 65 6c 6c 6f  ", b"hello"),
            ("\t68:65:6c:6c:6f\r\n", b"hello"),
            # Repeated / trailing colons and spaces
            ("68::65:6c:", b"hel"),
            # Plain text (non-hex) falls back to UTF-8 verbatim
            ("hello world", b"hello world"),
            ("<html><body>hi</body></html>", b"<html><body>hi</body></html>"),
            # Odd-length hex falls back to UTF-8 verbatim
            ("abc", b"abc"),
            ("68:65:6", b"68:65:6"),
            # Empty and separator-only strings fall back to UTF-8 verbatim (NOT empty bytes for ":::")
            ("", b""),
            ("   ", b"   "),
            (":::", b":::"),
            (": : :", b": : :"),
            # Internal non-space ASCII whitespace is NOT valid hex — falls back to UTF-8
            ("68\t65", b"68\t65"),
            ("68\n65", b"68\n65"),
            ("68\r65", b"68\r65"),
            ("68\x0b65", b"68\x0b65"),
            ("68\x0c65", b"68\x0c65"),
            # Non-ASCII characters fall back to UTF-8
            ("café", "café".encode()),
        ],
    )
    def test_decode_semantics(self, raw, expected):
        assert _decode_tshark_file_data(raw) == expected

    def test_surrogateescape_preserved_on_fallback(self):
        s = "bad\udcffdata"
        assert _decode_tshark_file_data(s) == b"bad\xffdata"


# ---------------------------------------------------------------------------
# carve_http_payloads
# ---------------------------------------------------------------------------


class TestCarveStreaming:
    def test_carved_payload_is_wrapped_read_only_and_hashes_original(self, tmp_path):
        payload = b"MZ" + b"malware bytes" * 20
        line = f"1700000000.0\t3\tapplication/octet-stream\t{len(payload)}\t{payload.hex()}\n"
        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", return_value=FakePopen([line])),
        ):
            results = carve_http_payloads("dummy.pcap", str(tmp_path))

        stored = tmp_path / f"{hashlib.sha256(payload).hexdigest()}.carved.gz"
        assert results[0]["path"] == str(stored)
        assert results[0]["sha256"] == hashlib.sha256(payload).hexdigest()
        assert stored.read_bytes() != payload
        assert stored.stat().st_mode & 0o777 == 0o400
        assert read_carved(stored) == payload

    def test_same_bytes_use_one_wrapped_file_and_keep_each_flow(self, tmp_path):
        lines = [
            "1700000000.0\t3\ttext/plain\t5\thello\t10.0.0.1\t8.8.8.8\n",
            "1700000001.0\t4\ttext/plain\t5\thello\t10.0.0.2\t8.8.4.4\n",
        ]
        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", return_value=FakePopen(lines)),
        ):
            results = carve_http_payloads("dummy.pcap", str(tmp_path))

        assert len(results) == 2
        assert results[0]["path"] == results[1]["path"]
        assert [r["src_ip"] for r in results] == ["10.0.0.1", "10.0.0.2"]
        assert len(list(tmp_path.iterdir())) == 1

    def test_exclusive_create_failure_preserves_existing_file(self, tmp_path):
        existing = tmp_path / f"{hashlib.sha256(b'hello').hexdigest()}.carved.gz"
        existing.write_bytes(b"pre-existing contents")
        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", return_value=FakePopen([CARVE_LINE])),
        ):
            results = carve_http_payloads("dummy.pcap", str(tmp_path))

        assert results == []
        assert existing.read_bytes() == b"pre-existing contents"
        assert list(tmp_path.iterdir()) == [existing]

    def test_caps_truncate_with_warning(self, tmp_path, monkeypatch):
        from app import config as C

        monkeypatch.setattr(C, "CARVE_MAX_FILES", 2)
        monkeypatch.setattr(C, "CARVE_MAX_FILE_BYTES", 5)
        monkeypatch.setattr(C, "CARVE_MAX_TOTAL_BYTES", 8)
        lines = [
            "1\t1\ttext/plain\t6\t12345x\n",  # per-file cap
            "2\t2\ttext/plain\t5\thello\n",
            "3\t3\ttext/plain\t5\tworld\n",  # total-byte cap
            "4\t4\ttext/plain\t1\tx\n",
        ]
        warnings = []
        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", return_value=FakePopen(lines)),
        ):
            results = carve_http_payloads("dummy.pcap", str(tmp_path), warnings=warnings)

        assert [r["tcp_stream"] for r in results] == ["2", "4"]
        assert warnings == ["carve_truncated"]
        assert len(list(tmp_path.glob("*.carved.gz"))) == 2
        assert not list(tmp_path.glob(".carve-*.tmp"))

    def test_legacy_unwrapped_carve_is_readable(self, tmp_path):
        legacy = tmp_path / "old.bin"
        legacy.write_bytes(b"old payload")
        assert read_carved(legacy) == b"old payload"
        legacy.write_bytes(WRAPPED_CARVE_HEADER + b"not gzip")
        assert read_carved(legacy) == WRAPPED_CARVE_HEADER + b"not gzip"

    def test_carve_uses_popen_streaming(self, tmp_path):
        fake = FakePopen([CARVE_LINE])
        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", return_value=fake) as popen_mock,
        ):
            results = carve_http_payloads("dummy.pcap", str(tmp_path))

        assert popen_mock.called
        cmd = popen_mock.call_args[0][0]
        assert cmd[cmd.index("--") + 1] == "/usr/bin/tshark"
        assert popen_mock.call_args.kwargs.get("env", {}).get("HOME")
        assert popen_mock.call_args.kwargs.get("stdout") == subprocess.PIPE
        assert popen_mock.call_args.kwargs.get("text") is True

        assert len(results) == 1
        expected_sha = hashlib.sha256(b"hello").hexdigest()
        r = results[0]
        assert r["time"] == "1700000000.0"
        assert r["tcp_stream"] == "3"
        assert r["content_type"] == "text/html"
        assert r["content_length"] == "5"
        assert r["sha256"] == expected_sha
        carved = tmp_path / f"{expected_sha}.carved.gz"
        assert r["path"] == str(carved)
        assert read_carved(carved) == b"hello"

    def test_carve_empty_output(self, tmp_path):
        fake = FakePopen([])
        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", return_value=fake),
        ):
            results = carve_http_payloads("dummy.pcap", str(tmp_path))
        assert results == []

    def test_carve_malformed_lines_skipped(self, tmp_path):
        fake = FakePopen(["too\tfew\tfields\n", "\n", CARVE_LINE])
        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", return_value=fake),
        ):
            results = carve_http_payloads("dummy.pcap", str(tmp_path))
        assert len(results) == 1
        assert results[0]["sha256"] == hashlib.sha256(b"hello").hexdigest()

    def test_carve_decodes_compact_hex_file_data(self, tmp_path):
        payload = b"\x00\xffABC"
        line = f"1700000000.0\t3\tapplication/octet-stream\t5\t{payload.hex()}\n"
        fake = FakePopen([line])
        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", return_value=fake),
        ):
            results = carve_http_payloads("dummy.pcap", str(tmp_path))

        expected_sha = hashlib.sha256(payload).hexdigest()
        carved = tmp_path / f"{expected_sha}.carved.gz"
        assert results[0]["sha256"] == expected_sha
        assert read_carved(carved) == payload

    def test_carve_decodes_colon_separated_hex_file_data(self, tmp_path):
        payload = b"hello"
        line = "1700000000.0\t3\ttext/plain\t5\t68:65:6c:6c:6f\n"
        fake = FakePopen([line])
        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", return_value=fake),
        ):
            results = carve_http_payloads("dummy.pcap", str(tmp_path))

        expected_sha = hashlib.sha256(payload).hexdigest()
        carved = tmp_path / f"{expected_sha}.carved.gz"
        assert results[0]["sha256"] == expected_sha
        assert read_carved(carved) == payload

    def test_oversized_encoded_body_is_drained_before_decode(self, tmp_path, monkeypatch):
        from app import config as C
        from app.pipeline import carve as carve_mod

        monkeypatch.setattr(C, "CARVE_MAX_FILE_BYTES", 5)
        oversized_line = "1\t1\ttext/plain\t50000\t" + "a" * 100_000 + "\n"
        encoded_over_cap = "2\t2\ttext/plain\t6\t68656c6c6f21\n"

        class BoundedPipe(io.StringIO):
            def readline(self, size=-1):
                assert 0 < size < 100_000, "carve must use bounded reads"
                return super().readline(size)

        fake = FakePopen([])
        fake.stdout = BoundedPipe(oversized_line + encoded_over_cap + CARVE_LINE)
        warnings = []
        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", return_value=fake),
            patch.object(carve_mod, "_decode_tshark_file_data", side_effect=AssertionError("full-field decode ran")),
        ):
            results = carve_http_payloads("dummy.pcap", str(tmp_path), warnings=warnings)

        assert [row["tcp_stream"] for row in results] == ["3"]
        assert read_carved(results[0]["path"]) == b"hello"
        assert warnings == ["carve_truncated"]

    @pytest.mark.parametrize("fused", [False, True], ids=["standalone", "fused"])
    def test_accepted_colon_hex_body_keeps_peak_memory_near_encoded_line(self, tmp_path, monkeypatch, fused):
        from app import config as C
        from app.pipeline.tshark_fused import FUSED_FIELDS, FusedSession

        file_bytes = 8 * 1024 * 1024
        monkeypatch.setattr(C, "CARVE_MAX_FILE_BYTES", file_bytes)
        monkeypatch.setattr(C, "CARVE_MAX_TOTAL_BYTES", file_bytes)
        body = "ab:" * (file_bytes - 1) + "ab"
        if fused:
            fields = {
                "frame.time_epoch": "1700000000.0",
                "tcp.stream": "3",
                "http.content_type": "application/octet-stream",
                "http.content_length": str(file_bytes),
                "http.file_data": body,
            }
            line = "|".join(f'"{fields[name]}"' if name in fields else "" for name in FUSED_FIELDS) + "\n"
        else:
            line = f"1700000000.0\t3\tapplication/octet-stream\t{file_bytes}\t{body}\n"
        expected_sha = hashlib.sha256(b"\xab" * file_bytes).hexdigest()
        fake = FakePopen([line])

        tracemalloc.start()
        try:
            with (
                patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
                patch("subprocess.Popen", return_value=fake),
            ):
                if fused:
                    session = FusedSession("dummy.pcap", str(tmp_path))
                    session.run_once()
                    results = session.carved
                else:
                    results = carve_http_payloads("dummy.pcap", str(tmp_path))
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        assert len(results) == 1
        assert results[0]["sha256"] == expected_sha
        # The encoded line already exists when tracing starts. Decoding needs
        # only a few chunks of scratch space, independent of the body length.
        assert peak < 6 * 1024**2, f"carve allocated {peak} bytes for a {len(line)}-byte encoded line"
        assert read_carved(results[0]["path"]) == b"\xab" * file_bytes

    def test_carve_timeout_keeps_partial_results_and_flags_timeout(self, tmp_path, monkeypatch):
        """Watchdog timeout kills tshark, retains already-carved files, and marks timed_out."""
        monkeypatch.setattr("app.config.CARVE_TIMEOUT_SECONDS", 0.05)
        line_with_ips = "1700000000.0\t3\ttext/html\t5\t68656c6c6f\t10.0.0.5\t203.0.113.9\t\t\n"
        # First line yields immediately, second blocks long enough for watchdog to fire.
        import threading

        gate = threading.Event()

        class _SlowSecondPopen(FakePopen):
            def __init__(self):
                super().__init__([])
                self.stdout = FakePipe(self._gen())

            def _gen(self):
                yield line_with_ips
                gate.wait(5)

            def kill(self):
                super().kill()
                gate.set()

        fake = _SlowSecondPopen()
        phase = FakePhase()
        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", return_value=fake),
        ):
            results = carve_http_payloads("dummy.pcap", str(tmp_path), phase=phase)

        assert fake.killed
        assert getattr(results, "timed_out", False) is True
        assert len(results) == 1
        r = results[0]
        expected_sha = hashlib.sha256(b"hello").hexdigest()
        assert r["sha256"] == expected_sha
        assert r["src_ip"] == "10.0.0.5"
        assert r["dst_ip"] == "203.0.113.9"
        assert read_carved(tmp_path / f"{expected_sha}.carved.gz") == b"hello"

    def test_carve_timeout_expired_retains_output_and_flags_timeout(self, tmp_path):
        """Simulated subprocess.TimeoutExpired with stdout preserves carved records."""
        line_with_ips = "1700000000.0\t7\tapplication/octet-stream\t4\tdeadbeef\t10.0.0.9\t198.51.100.4\t\t\n"

        class _TimeoutWaitPopen(FakePopen):
            def wait(self, timeout=None):
                raise subprocess.TimeoutExpired(
                    cmd=["tshark"],
                    timeout=300,
                    output=line_with_ips.encode("utf-8"),
                )

        fake = _TimeoutWaitPopen([])
        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", return_value=fake),
        ):
            results = carve_http_payloads("dummy.pcap", str(tmp_path))

        assert getattr(results, "timed_out", False) is True
        assert len(results) == 1
        r = results[0]
        expected = bytes.fromhex("deadbeef")
        expected_sha = hashlib.sha256(expected).hexdigest()
        assert r["tcp_stream"] == "7"
        assert r["sha256"] == expected_sha
        assert r["src_ip"] == "10.0.0.9"
        assert r["dst_ip"] == "198.51.100.4"
        assert read_carved(tmp_path / f"{expected_sha}.carved.gz") == expected

    def test_carve_timeout_discards_unterminated_final_fragment_real_child(self, tmp_path, monkeypatch):
        """Real child killed mid-line: keep newline-terminated records, discard unterminated fragment."""
        import sys

        monkeypatch.setattr("app.config.CARVE_TIMEOUT_SECONDS", 0.2)
        output = (
            # Complete newline-terminated record (5-byte 'hello' payload)
            b"1700000000.0\t1\ttext/plain\t5\t68656c6c6f\t10.0.0.5\t203.0.113.9\t\t\n"
            # Incomplete trailing fragment: claims 100 bytes, only wrote 2 bytes ('AB'), NO newline
            b"1700000001.0\t2\tapplication/octet-stream\t100\t4142"
        )
        script = f"import os, time; os.write(1, {output!r}); time.sleep(30)"
        real_popen = subprocess.Popen

        def spawn_child(_cmd, **kwargs):
            child = real_popen([sys.executable, "-I", "-c", script], **kwargs)
            # Both records arrive in one pipe write. Wait for the fixture's output
            # without consuming it before handing the child to the real watchdog.
            assert child.stdout.buffer.peek(1), "fixture child exited without writing the records"
            return child

        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", side_effect=spawn_child),
        ):
            results = carve_http_payloads("dummy.pcap", str(tmp_path))

        assert getattr(results, "timed_out", False) is True
        assert len(results) == 1, f"expected only the complete line, got {results}"
        expected_sha = hashlib.sha256(b"hello").hexdigest()
        assert results[0]["tcp_stream"] == "1"
        assert results[0]["sha256"] == expected_sha
        assert results[0]["src_ip"] == "10.0.0.5"
        assert results[0]["dst_ip"] == "203.0.113.9"
        # No truncated 2-byte artifact may be written to disk.
        written_files = list(tmp_path.glob("*.carved.gz"))
        assert len(written_files) == 1
        assert read_carved(written_files[0]) == b"hello"

    def test_carve_timeout_expired_output_discards_unterminated_fragment(self, tmp_path):
        """TimeoutExpired.output ending mid-line keeps complete lines and drops the final fragment."""
        complete = "1700000000.0\t1\ttext/plain\t5\t68656c6c6f\t10.0.0.5\t198.51.100.7\t\t\n"
        truncated = "1700000001.0\t2\tapplication/octet-stream\t100\t4142"

        class _TimeoutWithPartial(FakePopen):
            def __init__(self, output):
                super().__init__([])
                self._output = output

            def wait(self, timeout=None):
                raise subprocess.TimeoutExpired(cmd=["tshark"], timeout=300, output=self._output)

        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", return_value=_TimeoutWithPartial(complete + truncated)),
        ):
            results = carve_http_payloads("dummy.pcap", str(tmp_path))

        assert getattr(results, "timed_out", False) is True
        assert len(results) == 1
        assert results[0]["tcp_stream"] == "1"
        assert len(list(tmp_path.glob("*.carved.gz"))) == 1

        # Output containing ONLY an unterminated fragment must produce zero carved files.
        only_partial_dir = tmp_path / "only_partial"
        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", return_value=_TimeoutWithPartial(truncated)),
        ):
            results2 = carve_http_payloads("dummy.pcap", str(only_partial_dir))

        assert getattr(results2, "timed_out", False) is True
        assert results2 == []
        assert list(only_partial_dir.glob("*.carved.gz")) == []

    def test_job_deadline_kills_silent_child_and_keeps_carved_evidence(self, tmp_path, monkeypatch):
        from app import config as C

        clock = SimpleNamespace(now=100.0)
        monkeypatch.setattr(progress, "time", SimpleNamespace(monotonic=lambda: clock.now))
        monkeypatch.setattr(C, "CARVE_TIMEOUT_SECONDS", 30)
        deadline = JobDeadline.after(10)
        watchdog = MagicMock()

        def timer(interval, expire):
            assert interval == 10
            watchdog.expire = expire
            return watchdog

        def lines():
            yield CARVE_LINE
            clock.now = deadline.expires_at
            watchdog.expire()

        fake = FakePopen(lines())
        warnings = []
        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", return_value=fake),
            patch.object(threading, "Timer", side_effect=timer),
        ):
            results = carve_http_payloads("dummy.pcap", str(tmp_path), deadline=deadline, warnings=warnings)

        watchdog.start.assert_called_once()
        watchdog.cancel.assert_called_once()
        assert fake.killed
        assert len(results) == 1
        assert read_carved(results[0]["path"]) == b"hello"
        assert warnings == ["job_deadline"]

    def test_carve_exec_failure_raises_carve_error(self, tmp_path):
        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", side_effect=OSError("no such binary")),
            pytest.raises(CarveError, match="tshark exec failed"),
        ):
            carve_http_payloads("dummy.pcap", str(tmp_path))

    def test_carve_nonzero_exit_without_payloads_fails_but_keeps_valid_partial_payloads(self, tmp_path):
        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", return_value=FakePopen([], exit_code=2)),
            pytest.raises(CarveError, match="tshark exited with code 2"),
        ):
            carve_http_payloads("dummy.pcap", str(tmp_path / "empty"))

        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", return_value=FakePopen([CARVE_LINE], exit_code=2)),
        ):
            results = carve_http_payloads("dummy.pcap", str(tmp_path / "partial"))
        assert len(results) == 1
        assert results[0]["tcp_stream"] == "3"

    def test_carve_early_exit_kills_process(self, tmp_path):
        # should_skip: False at the pre-flight check, True on the first loop iteration.
        phase = FakePhase(skip_after=1)
        fake = FakePopen([CARVE_LINE, CARVE_LINE])
        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", return_value=fake),
        ):
            results = carve_http_payloads("dummy.pcap", str(tmp_path), phase=phase)
        assert results == []
        assert fake.killed
        assert phase.done_msgs == ["HTTP carving skipped."]

    def test_carve_progress_monotone_and_capped(self, tmp_path):
        lines = [f"1700000000.{i}\t{i}\ttext/html\t7\tbody{i:03d}\n" for i in range(60)]
        phase = FakePhase()
        fake = FakePopen(lines)
        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", return_value=fake),
        ):
            results = carve_http_payloads("dummy.pcap", str(tmp_path), phase=phase)
        assert len(results) == 60
        pcts = [p for p, _ in phase.sets]
        assert pcts == sorted(pcts), "progress must be monotone"
        assert max(pcts) <= 90
        assert phase.done_msgs == ["Carved 60 bodies."]


# ---------------------------------------------------------------------------
# extract_certificates_tshark
# ---------------------------------------------------------------------------


class TestTlsExtractStreaming:
    def _pcap(self, tmp_path):
        pcap = tmp_path / "capture.pcap"
        pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
        return pcap

    def test_tls_extract_streams(self, tmp_path):
        fake = FakePopen([])
        with (
            patch.object(tls_mod, "find_bin", return_value="/usr/bin/tshark"),
            patch.object(tls_mod.subprocess, "Popen", return_value=fake) as popen_mock,
        ):
            certs = tls_mod.extract_certificates_tshark(self._pcap(tmp_path))
        assert certs == []
        assert popen_mock.called
        assert popen_mock.call_args.kwargs.get("stdout") == subprocess.PIPE
        assert popen_mock.call_args.kwargs.get("text") is True

    def test_tls_timeout_keeps_partial_certs_and_flags_timeout(self, tmp_path, monkeypatch):
        monkeypatch.setattr("app.config.TLS_EXTRACT_TIMEOUT_SECONDS", 0.05)
        import threading

        gate = threading.Event()
        der = _make_der_cert("partial.example")
        valid_line = f"1|10.0.0.1|93.184.216.34|443|{der.hex()}|partial.example\n"

        class _SlowSecondPopen(FakePopen):
            def __init__(self):
                super().__init__([])
                self.stdout = self._gen()

            def _gen(self):
                yield valid_line
                gate.wait(5)

            def kill(self):
                super().kill()
                gate.set()

        fake = _SlowSecondPopen()
        with (
            patch.object(tls_mod, "find_bin", return_value="/usr/bin/tshark"),
            patch.object(tls_mod.subprocess, "Popen", return_value=fake),
        ):
            certs = tls_mod.extract_certificates_tshark(self._pcap(tmp_path))
        assert fake.killed
        assert getattr(certs, "timed_out", False) is True
        if tls_mod.HAS_CRYPTOGRAPHY:
            assert len(certs) == 1
            assert certs[0].subject_cn == "partial.example"

    @pytest.mark.skipif(not tls_mod.HAS_CRYPTOGRAPHY, reason="cryptography not installed")
    def test_tls_timeout_expired_retains_partial_certs_in_analysis(self, tmp_path):
        der = _make_der_cert("timeout-cert.example")
        cert_line = f"1|10.0.0.1|93.184.216.34|443|{der.hex()}|timeout-cert.example\n"

        class _TimeoutWaitPopen(FakePopen):
            def wait(self, timeout=None):
                raise subprocess.TimeoutExpired(
                    cmd=["tshark"],
                    timeout=300,
                    output=cert_line,
                )

        fake = _TimeoutWaitPopen([])
        with (
            patch.object(tls_mod, "find_bin", return_value="/usr/bin/tshark"),
            patch.object(tls_mod.subprocess, "Popen", return_value=fake),
        ):
            analysis = tls_mod.analyze_certificates(pcap_path=self._pcap(tmp_path))

        assert analysis["timed_out"] is True
        assert analysis["total_certificates"] == 1
        assert analysis["certificates"][0]["subject_cn"] == "timeout-cert.example"

    def test_tls_exec_failure_returns_empty(self, tmp_path):
        with (
            patch.object(tls_mod, "find_bin", return_value="/usr/bin/tshark"),
            patch.object(tls_mod.subprocess, "Popen", side_effect=OSError("no such binary")),
        ):
            certs = tls_mod.extract_certificates_tshark(self._pcap(tmp_path))
        assert certs == []

    def test_tls_nonzero_rc_without_certs_returns_empty(self, tmp_path):
        fake = FakePopen([], exit_code=2)
        with (
            patch.object(tls_mod, "find_bin", return_value="/usr/bin/tshark"),
            patch.object(tls_mod.subprocess, "Popen", return_value=fake),
        ):
            certs = tls_mod.extract_certificates_tshark(self._pcap(tmp_path))
        assert certs == []

    @pytest.mark.skipif(not tls_mod.HAS_CRYPTOGRAPHY, reason="cryptography not installed")
    def test_tls_parses_cert_line(self, tmp_path):
        der = _make_der_cert()
        line = f"1|10.0.0.1|93.184.216.34|443|{der.hex()}|evil.example\n"
        fake = FakePopen([line, "\n"])
        with (
            patch.object(tls_mod, "find_bin", return_value="/usr/bin/tshark"),
            patch.object(tls_mod.subprocess, "Popen", return_value=fake),
        ):
            certs = tls_mod.extract_certificates_tshark(self._pcap(tmp_path))
        assert len(certs) == 1
        cert = certs[0]
        assert cert.fingerprint_sha256 == hashlib.sha256(der).hexdigest()
        assert cert.subject_cn == "evil.example"
        assert cert.is_self_signed
        assert cert.src_ip == "10.0.0.1"
        assert cert.dst_ip == "93.184.216.34"
        assert cert.dst_port == 443
        assert cert.server_name == "evil.example"

    @pytest.mark.skipif(not tls_mod.HAS_CRYPTOGRAPHY, reason="cryptography not installed")
    def test_tls_nonzero_rc_with_certs_keeps_certs(self, tmp_path):
        # tshark sometimes exits non-zero after emitting valid records (e.g. cut-short
        # capture). Parsed certificates must not be discarded.
        der = _make_der_cert()
        line = f"1|10.0.0.1|93.184.216.34|443|{der.hex()}|evil.example\n"
        fake = FakePopen([line], exit_code=2)
        with (
            patch.object(tls_mod, "find_bin", return_value="/usr/bin/tshark"),
            patch.object(tls_mod.subprocess, "Popen", return_value=fake),
        ):
            certs = tls_mod.extract_certificates_tshark(self._pcap(tmp_path))
        assert len(certs) == 1

    def test_tls_progress_monotone_and_capped(self, tmp_path):
        phase = FakePhase()
        lines = [f"junk-line-{i}\n" for i in range(25)]
        fake = FakePopen(lines)
        with (
            patch.object(tls_mod, "find_bin", return_value="/usr/bin/tshark"),
            patch.object(tls_mod.subprocess, "Popen", return_value=fake),
        ):
            certs = tls_mod.extract_certificates_tshark(self._pcap(tmp_path), phase=phase)
        assert certs == []
        pcts = [p for p, _ in phase.sets]
        assert pcts == sorted(pcts), "progress must be monotone"
        assert max(pcts) <= 80


# ---------------------------------------------------------------------------
# Runner warning propagation on TLS / carve timeout (B7)
# ---------------------------------------------------------------------------


class TestRunnerTimeoutWarnings:
    """Runner must emit explicit warning codes and retain partial TLS/carve outputs."""

    @pytest.mark.skipif(not tls_mod.HAS_CRYPTOGRAPHY, reason="cryptography not installed")
    def test_runner_surfaces_tls_and_carve_timeout_warnings_and_keeps_results(self, tmp_path, monkeypatch):
        from app import config as C
        from app.pipeline import runner as R
        from app.pipeline.progress import CallbackProgress
        from app.pipeline.runner import (
            WARNING_CARVE_TIMEOUT,
            WARNING_TLS_CERTS_TIMEOUT,
            PipelineOptions,
            run_pipeline,
        )

        monkeypatch.setattr(C, "ZEEK_DIR", tmp_path / "zeek")
        monkeypatch.setattr(C, "CARVE_DIR", tmp_path / "carved")
        pcap = tmp_path / "capture.pcap"
        pcap.write_bytes(b"\xd4\xc3\xb2\xa1")

        der = _make_der_cert("runner-timeout.example")
        cert_line = f"1|10.0.0.1|93.184.216.34|443|{der.hex()}|runner-timeout.example\n"
        carve_line = "1700000000.0\t4\ttext/plain\t5\t68656c6c6f\t10.0.0.5\t198.51.100.7\t\t\n"

        def _fused_line(values: dict[str, str]) -> str:
            from app.pipeline.tshark_fused import FUSED_FIELDS

            parts = []
            for field in FUSED_FIELDS:
                raw = values.get(field, "")
                parts.append(f'"{raw}"' if raw else "")
            return "|".join(parts) + "\n"

        fused_output = _fused_line(
            {
                "frame.number": "1",
                "ip.src": "10.0.0.1",
                "ip.dst": "93.184.216.34",
                "tcp.dstport": "443",
                "tls.handshake.certificate": der.hex(),
                "tls.handshake.extensions_server_name": "runner-timeout.example",
            }
        ) + _fused_line(
            {
                "frame.time_epoch": "1700000000.0",
                "tcp.stream": "4",
                "http.content_type": "text/plain",
                "http.content_length": "5",
                "http.file_data": "68656c6c6f",
                "ip.src": "10.0.0.5",
                "ip.dst": "198.51.100.7",
            }
        )

        class _TimeoutPopen(FakePopen):
            def __init__(self, output):
                super().__init__([])
                self._output = output

            def wait(self, timeout=None):
                raise subprocess.TimeoutExpired(cmd=["tshark"], timeout=300, output=self._output)

        popen_calls: list[list[str]] = []

        def fake_popen(cmd, **kwargs):
            popen_calls.append(list(cmd))
            if "tls.handshake.certificate" in cmd and "http.file_data" in cmd:
                return _TimeoutPopen(fused_output)
            if "tls.handshake.certificate" in cmd:
                return _TimeoutPopen(cert_line)
            return _TimeoutPopen(carve_line)

        dns_log = tmp_path / "dns.log"
        dns_log.write_text('{"query":"a.example"}\n', encoding="utf-8")
        monkeypatch.setattr(R, "run_zeek", lambda p, d, phase=None: {"dns.log": str(dns_log)})
        monkeypatch.setattr(R, "analyze_dns", lambda *a, **kw: {})

        with (
            patch("app.utils.common.find_bin", return_value="/usr/bin/tshark"),
            patch.object(tls_mod, "find_bin", return_value="/usr/bin/tshark"),
            patch("subprocess.Popen", side_effect=fake_popen),
        ):
            result = run_pipeline(
                pcap_path=str(pcap),
                case_id="timeout_case",
                options=PipelineOptions(
                    osint_enabled=False,
                    llm_enabled=False,
                    do_pyshark=False,
                    do_zeek=True,
                    do_carve=True,
                    do_yara=False,
                    pre_count=False,
                ),
                progress=CallbackProgress(callback=lambda _e: None, total_phases=0),
            )

        assert len(popen_calls) == 1
        assert WARNING_TLS_CERTS_TIMEOUT in result.warnings
        assert WARNING_CARVE_TIMEOUT in result.warnings
        assert "tls_certs" in result.stages_run
        assert "carve" in result.stages_run
        assert result.tls_analysis["timed_out"] is True
        assert result.tls_analysis["total_certificates"] == 1
        assert result.tls_analysis["certificates"][0]["subject_cn"] == "runner-timeout.example"

        expected_sha = hashlib.sha256(b"hello").hexdigest()
        assert len(result.carved_items) == 1
        assert result.carved_items[0]["sha256"] == expected_sha
        assert result.carved_items[0]["src_ip"] == "10.0.0.5"
        assert result.carved_items[0]["dst_ip"] == "198.51.100.7"
        assert expected_sha in result.features["artifacts"]["hashes"]


@pytest.mark.parametrize("fused", [False, True])
def test_review_each_http_body_has_its_own_bytes(tmp_path, fused):
    from app.pipeline.carve import CarveAccumulator
    from app.pipeline.tshark_fused import FUSED_FIELDS, _consume_carve, _field_bounds

    acc = CarveAccumulator(str(tmp_path))
    if fused:
        cells = {
            "frame.time_epoch": "123",
            "tcp.stream": "3",
            "http.content_type": "text/plain,text/html",
            "http.content_length": "1,2",
            "http.file_data": "41,4243",
        }
        line = "|".join(f'"{cells[n]}"' if n in cells else "" for n in FUSED_FIELDS)
        _consume_carve(line, _field_bounds(line), acc)
    else:
        acc.consume_line("123\t3\ttext/plain,text/html\t1,2\t41,4243\n")
    assert [read_carved(row["path"]) for row in acc.results] == [b"A", b"BC"]
    assert [row["content_length"] for row in acc.results] == ["1", "2"]
