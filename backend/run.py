"""Start live by default. Use --snapshot explicitly for the offline lesson."""
import argparse
import os
from pathlib import Path

import uvicorn

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--snapshot", action="store_true")
    mode.add_argument("--export", type=Path)
    args = parser.parse_args()
    os.environ.pop("SOC_EXPORT", None)
    os.environ["SOC_LIVE"] = "0" if args.snapshot or args.export else "1"
    if args.export:
        os.environ["SOC_EXPORT"] = str(args.export.resolve())
    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, access_log=False)
