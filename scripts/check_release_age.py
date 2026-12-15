"""Exit 0 if a package version was published at least 14 days ago, else 1.

Usage: python scripts/check_release_age.py npm|pypi <pkg> <version>
"""

import json
import subprocess
import sys
import urllib.parse
import urllib.request
from datetime import UTC, date, datetime


def is_old_enough(published_iso: str, today: date, min_days: int = 14) -> bool:
    published = datetime.fromisoformat(published_iso).astimezone(UTC).date()
    return (today - published).days >= min_days


def _npm_published(pkg: str, version: str) -> str:
    out = subprocess.run(
        ["npm", "view", pkg, "time", "--json"], check=True, capture_output=True, text=True
    ).stdout
    return str(json.loads(out)[version])


def _pypi_published(pkg: str, version: str) -> str:
    url = f"https://pypi.org/pypi/{urllib.parse.quote(pkg)}/{urllib.parse.quote(version)}/json"
    with urllib.request.urlopen(url, timeout=30) as resp:  # noqa: S310 - fixed https host
        return str(json.load(resp)["urls"][0]["upload_time_iso_8601"])


def main(argv: list[str]) -> int:
    if len(argv) != 4 or argv[1] not in ("npm", "pypi"):
        print(__doc__, file=sys.stderr)
        return 2
    _, registry, pkg, version = argv
    try:
        fetch = _npm_published if registry == "npm" else _pypi_published
        published = fetch(pkg, version)
    except Exception as exc:  # unknown package/version or network failure: fail closed
        print(f"cannot determine release date for {pkg}@{version}: {exc}", file=sys.stderr)
        return 1
    ok = is_old_enough(published, datetime.now(UTC).date())
    print(f"{pkg}@{version} published {published}: {'OK' if ok else 'TOO NEW'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
