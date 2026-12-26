"""AI Look application entry point."""
from __future__ import annotations

import asyncio
import sys

from core_engine import FindingsPipeline


async def main() -> None:
    pipeline = FindingsPipeline(enable_ai=False)
    await pipeline.db_manager.connect()
    try:
        print("AI Look core initialized. Use 'python main.py assess --scope-file <path> --target <url> --project-id <id>' for authorized Adapter 2 runs.")
    finally:
        await pipeline.close()


if __name__ == "__main__":
    if len(sys.argv) > 1:
        from adapters.adapter2.cli import cli_main

        raise SystemExit(cli_main(sys.argv[1:]))
    asyncio.run(main())
