"""Command line: python -m app.cli URL [URL ...] | --file sample_data/urls.txt"""

import argparse
import json
from pathlib import Path

from app.analyzer import analyze_urls


def read_urls(path: Path) -> list[str]:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return [x.strip() for x in lines if x.strip() and not x.startswith("#")]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Score URLs for phishing traits (no network access).")
    parser.add_argument("urls", nargs="*")
    parser.add_argument("--file")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    urls = list(args.urls)
    if args.file:
        path = Path(args.file)
        if not path.is_file():
            print(f"File not found: {path}")
            return 1
        urls += read_urls(path)
    if not urls:
        parser.error("give URLs or --file")
    report = analyze_urls(urls)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    for r in report["results"]:
        if r["status"] == "completed":
            print(f"{r['score']:3} {r['verdict']:10} {r['url_defanged']}")
        else:
            print(f"  - invalid    {r['reason']}")
    print(report["interpretation"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
