"""AI Look application entry point."""
from __future__ import annotations

import asyncio
import sys

from core_engine import FindingsPipeline

_ADAPTER2_COMMANDS = frozenset({"assess", "retest", "mission"})


async def main() -> None:
    pipeline = FindingsPipeline(enable_ai=False)
    await pipeline.db_manager.connect()
    try:
        print(
            "AI Look core initialized. Use 'python main.py status' (or 'ai-look status') for offline "
            "platform administration, or 'python main.py assess --scope-file <path> --target <url> "
            "--project-id <id>' for authorized Adapter 2 runs."
        )
    finally:
        await pipeline.close()


if __name__ == "__main__":
    if len(sys.argv) > 1:
        if sys.argv[1] in _ADAPTER2_COMMANDS:
            from adapters.adapter2.cli import cli_main

            raise SystemExit(cli_main(sys.argv[1:]))
        from ailook_cli.cli import main as offline_cli_main

        raise SystemExit(offline_cli_main(sys.argv[1:]))
    asyncio.run(main())
