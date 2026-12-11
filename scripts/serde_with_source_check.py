#!/usr/bin/env python3
"""Constrain temporary serde_with custody; never treat a source pin as approval."""
from datetime import date, datetime, timezone
from pathlib import Path
import re
import sys
import tomllib
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
URL = "https://github.com/sednalabs/ga4-mcp"
BASE_URLS = {"https://github.com/sednalabs/mcp-toolkit-rs", "https://github.com/sednalabs/rust-sdk"}
RECORD = ".cargo/source-custody.toml"


def read(root, path):
    with (root / path).open("rb") as handle:
        return tomllib.load(handle)


def validate(root: Path, today: date | None = None) -> list[str]:
    today = today or datetime.now(timezone.utc).date()
    try:
        patch = read(root, "Cargo.toml").get("patch", {}).get("crates-io", {})
        packages = read(root, "Cargo.lock")["package"]
        allowed = read(root, "deny.toml")["sources"]["allow-git"]
        records = read(root, RECORD) if (root / RECORD).exists() else {}
        own = []
        for package in packages:
            source = package.get("source", "")
            if source.startswith("git+"):
                parsed = urlsplit(source[4:])
                base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                if base not in BASE_URLS:
                    own.append(package)
        if not records:
            if own or URL in allowed or "serde_with" in patch:
                return ["temporary source must have a custody record"]
            return []
        if set(records) != {"serde_with"}:
            return ["only the tracked serde_with source may be admitted"]
        record = records["serde_with"]
        if record["url"] != URL or record["version"] != "3.25.0":
            return ["unexpected source URL or version"]
        if record["owner"] != "Sedna Labs maintainers" or not record["work_item"].strip():
            return ["source must have an owner and tracking work item"]
        for field, length in (("rev", 40), ("tree", 40), ("registry_sha256", 64), ("manifest_sha256", 64)):
            if not re.fullmatch(rf"[0-9a-f]{{{length}}}", record[field]):
                return [f"invalid source receipt: {field}"]
        started, expires = record["recorded_on"], record["expires"]
        if type(started) is not date or type(expires) is not date or not started <= today < expires or not 0 < (expires - started).days <= 30:
            return ["source custody term invalid or expired; reassess explicitly"]
        rev = record["rev"]
        if patch.get("serde_with") != {"git": URL, "rev": rev}:
            return ["manifest must use the exact immutable source, not a branch, tag or path"]
        if len(allowed) != 3 or set(allowed) != BASE_URLS | {URL}:
            return ["Git allowlist must not be broadened beyond the guarded source"]
        if len(own) != 1 or own[0].get("name") != "serde_with" or own[0].get("version") != record["version"] or own[0].get("source") != f"git+{URL}?rev={rev}#{rev}" or "checksum" in own[0]:
            return ["only the exact serde_with git package may use the additional source"]
        if sum(package.get("name") == "serde_with" for package in packages) != 1 or any(package.get("name") == "chrono" for package in packages):
            return ["locked graph must contain one serde_with and no Chrono"]
        return []
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        return [f"cannot validate source custody: {error}"]


if __name__ == "__main__":
    errors = validate(ROOT)
    for error in errors:
        print(error, file=sys.stderr)
    if not errors:
        print("exact source custody and expiry check passed")
    raise SystemExit(bool(errors))
