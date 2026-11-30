from __future__ import annotations

import subprocess
from collections.abc import Callable

from app import config as C
from app.security.parser_exec import parser_command
from app.utils.common import find_bin
from app.utils.logger import log_runtime_error


def count_packets_fast(pcap_path: str, *, on_incomplete_timeout: Callable[[], None] | None = None) -> int | None:
    """Count packets with fallback, optionally reporting a timeout without a complete count."""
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
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=True,
                timeout=C.PCAP_COUNT_TIMEOUT_SECONDS,
            )
            val = proc.stdout.strip()
            if val.isdigit():
                return int(val)
        except subprocess.CalledProcessError as e:
            log_runtime_error(f"Capinfos failed: {e.stderr}")
        except Exception as e:
            timed_out = isinstance(e, subprocess.TimeoutExpired)
            log_runtime_error(f"Unexpected error during capinfos count: {e}")

    # Fallback to tshark
    tshark = find_bin("tshark", cfg_key="cfg_tshark_bin")
    if tshark:
        try:
            # tshark -r file -T fields -e frame.number | wc -l
            # We'll just count lines in python to avoid shell pipe issues
            argv, env = parser_command([tshark, "-n", "-r", pcap_path, "-T", "fields", "-e", "frame.number"])
            proc = subprocess.run(
                argv,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=True,
                timeout=C.PCAP_COUNT_TIMEOUT_SECONDS,
            )
            return len(proc.stdout.splitlines())
        except subprocess.CalledProcessError as e:
            log_runtime_error(f"Tshark count failed: {e.stderr}")
        except Exception as e:
            timed_out |= isinstance(e, subprocess.TimeoutExpired)
            log_runtime_error(f"Unexpected error during tshark count: {e}")

    if timed_out and on_incomplete_timeout is not None:
        on_incomplete_timeout()
    return None
