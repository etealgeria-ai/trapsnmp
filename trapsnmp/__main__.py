"""Run the trapsnmp gateway and its console."""

from __future__ import annotations

import asyncio
import atexit
import logging
import sys
from logging.handlers import RotatingFileHandler

from trapsnmp.service import Service
from trapsnmp.settings import data_dir
from trapsnmp.tasks import spawn
from trapsnmp.web import serve


def _configure_logging() -> None:
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    if sys.stderr is not None and sys.stderr.isatty():
        stream = logging.StreamHandler()
        stream.setFormatter(formatter)
        root.addHandler(stream)
    try:
        path = data_dir() / "trapsnmp.log"
        handle = RotatingFileHandler(path, maxBytes=1_000_000, backupCount=5, encoding="utf-8")
    except OSError:
        return
    handle.setFormatter(formatter)
    root.addHandler(handle)


async def _amain() -> None:
    _configure_logging()
    service = Service()
    atexit.register(service.persist)

    async def _start() -> None:
        try:
            await service.start()
        except Exception:
            logging.getLogger("trapsnmp").exception("gateway start failed")

    spawn(_start(), name="gateway-start")
    await serve(service)


def main() -> None:
    try:
        asyncio.run(_amain())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
