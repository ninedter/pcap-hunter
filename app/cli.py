"""Console entry points for the workbench, API, supervisor, and offline analysis."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

logger = logging.getLogger(__name__)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pcap-hunter", description="PCAP Hunter command line")
    commands = parser.add_subparsers(dest="command", required=True)

    for command, port in (("web", 8501), ("api", 8000)):
        server = commands.add_parser(command, help=f"start the {command} server")
        server.add_argument("--host", default="127.0.0.1")
        server.add_argument("--port", type=int, default=port)

    commands.add_parser("agent-supervisor", help="start the case-scoped agent supervisor")

    analyze = commands.add_parser("analyze", help="run a PCAP analysis offline and write JSON to stdout")
    analyze.add_argument("pcap", type=Path)
    analyze.add_argument("--case-id", help="case identifier in the JSON result (defaults to the capture stem)")
    analyze.add_argument("--packet-limit", type=int, default=None, help="TShark packet cap; 0 means unlimited")
    analyze.add_argument("--no-zeek", action="store_true", help="skip Zeek and its DNS/TLS analysis")
    analyze.add_argument("--no-carve", action="store_true", help="skip HTTP payload carving")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Dispatch a console command and return its process exit status.

    Args:
        argv: Arguments without the executable name; defaults to ``sys.argv``.

    Returns:
        Zero for success, 2 for a missing capture, or 1 for analysis failure.
    """
    arguments = _parser().parse_args(argv)
    if arguments.command in {"web", "api"}:
        import uvicorn

        module = "app.web.app:create_app" if arguments.command == "web" else "app.api.app:create_app"
        uvicorn.run(module, factory=True, host=arguments.host, port=arguments.port)
        return 0

    if arguments.command == "agent-supervisor":
        from app.agents.supervisor import main as supervisor_main

        supervisor_main()
        return 0

    capture = arguments.pcap.expanduser().resolve()
    if not capture.is_file():
        logger.error("Capture does not exist or is not a file: %s", capture)
        print(f"Capture does not exist or is not a file: {capture}", file=sys.stderr)
        return 2

    from app.pipeline.progress import CallbackProgress
    from app.pipeline.runner import PipelineOptions, run_pipeline
    from app.security.capture_guard import guarded_parser_commands
    from app.security.egress import EgressPolicy

    options = PipelineOptions(
        osint_enabled=False,
        llm_enabled=False,
        egress_policy=EgressPolicy.OFFLINE,
        do_zeek=not arguments.no_zeek,
        do_carve=not arguments.no_carve,
        do_yara=False,
        pyshark_packet_limit=arguments.packet_limit,
    )
    try:
        with guarded_parser_commands():
            result = run_pipeline(
                str(capture),
                arguments.case_id or capture.stem,
                options,
                CallbackProgress(lambda _event: None, total_phases=10),
            )
        print(json.dumps(result.to_dict(), ensure_ascii=False, allow_nan=False))
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        logger.error("Analysis failed: %s", exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
