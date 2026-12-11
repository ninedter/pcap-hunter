from __future__ import annotations

import subprocess
from collections.abc import Callable

from app import config as C
from app.security.parser_exec import parser_command
from app.utils.common import find_bin
from app.utils.logger import log_runtime_error


def _capinfos_count(stdout: str) -> int | None:
    """The count column of ``capinfos -T -r -c``, which prints ``<file name>\t<count>``."""
    value = stdout.strip().rsplit("\t", 1)[-1]
    return int(value) if value.isascii() and value.isdigit() else None


def _tshark_packets(stdout: str) -> int:
    """Rows of ``-e frame.number -e frame.encap_type`` that hold a packet.

    TShark 4.2 and 4.6 number every pcapng Custom Block as a frame, with an empty encapsulation.
    """
    return sum(1 for line in stdout.splitlines() if line.partition("\t")[2].strip())


def count_packets_fast(pcap_path: str, *, on_incomplete_timeout: Callable[[], None] | None = None) -> int | None:
    """Count packets, not other numbered records, optionally reporting a timeout without a complete count."""
    timed_out = False
    # Try capinfos first (fastest)
    capinfos = find_bin("capinfos")
    if capinfos:
        try:
            # -T: Table output, -r: Headerless, -c: Count
            argv, env = parser_command([capinfos, "-T", "-r", "-c", pcap_path])
            proc = subprocess.run(
                argv,
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=C.PCAP_COUNT_TIMEOUT_SECONDS,
            )
            count = _capinfos_count(proc.stdout)
            if count is not None:
                return count
        except subprocess.CalledProcessError as e:
            log_runtime_error(f"Capinfos failed: {e.stderr}")
        except Exception as e:
            timed_out = isinstance(e, subprocess.TimeoutExpired)
            log_runtime_error(f"Unexpected error during capinfos count: {e}")

    # Fallback to tshark
    tshark = find_bin("tshark", cfg_key="cfg_tshark_bin")
    if tshark:
        try:
            # Count packet rows in Python. A TShark without frame.encap_type fails here: no count.
            argv, env = parser_command(
                [tshark, "-n", "-r", pcap_path, "-T", "fields", "-e", "frame.number", "-e", "frame.encap_type"]
            )
            proc = subprocess.run(
                argv,
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=C.PCAP_COUNT_TIMEOUT_SECONDS,
            )
            return _tshark_packets(proc.stdout)
        except subprocess.CalledProcessError as e:
            log_runtime_error(f"Tshark count failed: {e.stderr}")
        except Exception as e:
            timed_out |= isinstance(e, subprocess.TimeoutExpired)
            log_runtime_error(f"Unexpected error during tshark count: {e}")

    if timed_out and on_incomplete_timeout is not None:
        on_incomplete_timeout()
    return None
