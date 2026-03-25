from __future__ import annotations

import argparse
import asyncio
import json
import logging
import signal
import sys
from contextlib import suppress
from pathlib import Path
from typing import Optional, TextIO

from log_normalizer.normalizer import LogNormalizer, NormalizationError

LOGGER = logging.getLogger("log_normalizer")
DEFAULT_PORT = 5044
MAX_LINE_BYTES = 1024 * 1024


class OutputSink:
    def __init__(self, path: Optional[str]) -> None:
        self._path = path
        self._handle: Optional[TextIO] = None

    def open(self) -> None:
        if self._path:
            output_path = Path(self._path)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            self._handle = output_path.open("a", encoding="utf-8")
        else:
            self._handle = sys.stdout

    def write_record(self, record: dict) -> None:
        if self._handle is None:
            raise RuntimeError("sink is not open")
        self._handle.write(json.dumps(record, separators=(",", ":")) + "\n")
        self._handle.flush()

    def close(self) -> None:
        if self._handle and self._handle is not sys.stdout:
            self._handle.close()
        self._handle = None


async def handle_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    normalizer: LogNormalizer,
    sink: OutputSink,
) -> None:
    peer = writer.get_extra_info("peername")
    LOGGER.info("connection opened: %s", peer)
    try:
        while True:
            try:
                raw = await reader.readline()
            except ValueError:
                LOGGER.warning("dropping oversized line from %s", peer)
                break

            if not raw:
                break

            line = raw.decode("utf-8", errors="replace").strip()
            if not line:
                continue

            try:
                record = normalizer.normalize_line(line)
                sink.write_record(record)
            except NormalizationError as exc:
                LOGGER.warning("failed to normalize line from %s: %s", peer, exc)
            except Exception:
                LOGGER.exception("unexpected error while processing line from %s", peer)
    finally:
        LOGGER.info("connection closed: %s", peer)
        writer.close()
        with suppress(Exception):
            await writer.wait_closed()


async def run_server(host: str, port: int, sink: OutputSink) -> None:
    normalizer = LogNormalizer()
    server = await asyncio.start_server(
        lambda reader, writer: handle_client(reader, writer, normalizer, sink),
        host=host,
        port=port,
        limit=MAX_LINE_BYTES,
    )

    addresses = ", ".join(str(sock.getsockname()) for sock in server.sockets or [])
    LOGGER.info("listening on %s", addresses)

    stop_event = asyncio.Event()

    def _request_stop() -> None:
        LOGGER.info("shutdown requested")
        stop_event.set()

    loop = asyncio.get_running_loop()
    for signame in (signal.SIGINT, signal.SIGTERM):
        with suppress(NotImplementedError):
            loop.add_signal_handler(signame, _request_stop)

    async with server:
        await stop_event.wait()
        server.close()
        await server.wait_closed()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="TCP log normalizer service")
    parser.add_argument("--host", default="0.0.0.0", help="bind host (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="bind port (default: 5044)")
    parser.add_argument("--output", help="optional NDJSON file sink; defaults to stdout")
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="application log level",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    sink = OutputSink(args.output)
    sink.open()
    try:
        asyncio.run(run_server(args.host, args.port, sink))
    finally:
        sink.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
