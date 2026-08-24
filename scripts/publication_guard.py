#!/usr/bin/env python3
"""Portable public-content scanner that never reports forbidden plaintext."""

from __future__ import annotations

import argparse
import hashlib
import re
import stat
import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

# Long sliding windows catch embedded private identifiers without turning
# generic repository-name fragments into false positives. Exact identifiers
# shorter than this are still hashed and compared as whole terms.
MIN_SUBSTRING = 20
IDENTIFIER = re.compile(r"[a-z0-9][a-z0-9._@:/+-]{3,}", re.IGNORECASE)
URL = re.compile(r"https?://[^\s<>'\"]+", re.IGNORECASE)
RUNTIME_PATH = re.compile(
    r"(?:^|/)(?:hosts\.yml|credentials\.xml|state\.json|secrets?\.json)$",
    re.IGNORECASE,
)

GENERIC_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private key", re.compile(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----")),
    ("GitHub token", re.compile(r"\b(?:gh[opusr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    (
        "credential assignment",
        re.compile(
            r"(?im)^\s*(?:password|passwd|secret|api[_-]?key|access[_-]?token)"
            r"\s*[:=]\s*[^${\s][^\s#]{7,}\s*$"
        ),
    ),
    (
        "private host path",
        re.compile(r"/(?:home|Users)/[A-Za-z0-9._-]+/(?:projects|Documents|Desktop)/"),
    ),
    (
        "runtime credential state",
        re.compile(r"(?:^|/)(?:hosts\.yml|credentials\.xml|secrets?\.json)$", re.IGNORECASE),
    ),
)


def digest(value: str) -> str:
    return hashlib.sha256(value.casefold().encode("utf-8")).hexdigest()


def derived_terms(value: str) -> set[str]:
    normalized = value.strip().casefold()
    if not normalized or normalized.startswith("#"):
        return set()

    terms = {normalized}
    for match in IDENTIFIER.finditer(normalized):
        terms.add(match.group(0).strip("./:@+-"))
    for match in URL.finditer(normalized):
        parsed = urlsplit(match.group(0))
        terms.update(filter(None, (parsed.hostname, unquote(parsed.path))))
        terms.update(segment for segment in unquote(parsed.path).split("/") if segment)
        for key, item in parse_qsl(parsed.query, keep_blank_values=True):
            terms.update(filter(None, (key, item)))

    expanded: set[str] = set()
    for term in terms:
        if not term:
            continue
        expanded.add(term)
        if len(term) < MIN_SUBSTRING:
            continue
        for width in range(MIN_SUBSTRING, min(len(term), 64) + 1):
            for start in range(0, len(term) - width + 1):
                expanded.add(term[start : start + width])
    return expanded


def validate_denylist(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or path.is_symlink():
        raise ValueError("denylist must be a regular non-symlink file")
    if stat.S_IMODE(info.st_mode) != 0o600:
        raise ValueError("denylist mode must be 0600")


def hashes_from_denylist(path: Path) -> set[str]:
    validate_denylist(path)
    hashes: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        hashes.update(digest(term) for term in derived_terms(line))
    return hashes


def read_hash_file(path: Path | None) -> set[str]:
    if path is None or not path.exists():
        return set()
    hashes: set[str] = set()
    for line in path.read_text(encoding="ascii").splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        if not re.fullmatch(r"[0-9a-f]{64}", value):
            raise ValueError(f"invalid SHA-256 line in {path}")
        hashes.add(value)
    return hashes


def unsafe_url(text: str) -> bool:
    for match in URL.finditer(text):
        parsed = urlsplit(match.group(0))
        if parsed.scheme.casefold() == "https":
            continue
        if parsed.hostname in {"127.0.0.1", "localhost", "controller"}:
            continue
        return True
    return False


def scan_text(label: str, text: str, forbidden_hashes: set[str]) -> list[str]:
    findings: list[str] = []
    for rule_name, pattern in GENERIC_RULES:
        if pattern.search(text):
            findings.append(f"{label}: {rule_name}")
    if unsafe_url(text):
        findings.append(f"{label}: unsafe cleartext URL")
    if forbidden_hashes:
        for term in derived_terms(text):
            if digest(term) in forbidden_hashes:
                findings.append(f"{label}: private denylist hash match")
                break
    return findings


def scan_path(path: Path, forbidden_hashes: set[str]) -> list[str]:
    findings: list[str] = []
    if RUNTIME_PATH.search(path.as_posix()):
        findings.append(f"{path}: runtime credential state")
    try:
        data = path.read_bytes()
    except OSError as error:
        findings.append(f"{path}: cannot read: {error.strerror}")
        return findings
    if b"\x00" in data:
        return findings
    findings.extend(
        scan_text(str(path), data.decode("utf-8", errors="replace"), forbidden_hashes)
    )
    return findings


def git(repository: Path, *arguments: str, text: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(repository), *arguments],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
    )


def cmd_hash(args: argparse.Namespace) -> int:
    hashes = sorted(hashes_from_denylist(args.denylist))
    args.output.write_text("\n".join(hashes) + ("\n" if hashes else ""), encoding="ascii")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    forbidden = read_hash_file(args.hash_file)
    if args.denylist is not None:
        forbidden.update(hashes_from_denylist(args.denylist))
    findings: list[str] = []
    for raw_path in args.paths:
        findings.extend(scan_path(Path(raw_path), forbidden))
    for finding in findings:
        print(finding, file=sys.stderr)
    return 1 if findings else 0


def cmd_scan_git(args: argparse.Namespace) -> int:
    forbidden = read_hash_file(args.hash_file)
    if args.denylist is not None:
        forbidden.update(hashes_from_denylist(args.denylist))

    repository = args.repository.resolve()
    objects = git(repository, "rev-list", "--objects", "--all").stdout.splitlines()
    findings: list[str] = []
    for line in objects:
        object_id, _, object_path = line.partition(" ")
        object_type = git(repository, "cat-file", "-t", object_id).stdout.strip()
        if object_path:
            findings.extend(
                scan_text(f"git-object-path:{object_id}", object_path, forbidden)
            )
        if object_type not in {"blob", "commit", "tag"}:
            continue
        data = git(repository, "cat-file", object_type, object_id, text=False).stdout
        if b"\x00" in data:
            continue
        findings.extend(
            scan_text(
                f"git-object:{object_id}",
                data.decode("utf-8", errors="replace"),
                forbidden,
            )
        )

    for finding in findings:
        print(finding, file=sys.stderr)
    return 1 if findings else 0


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser()
    subcommands = result.add_subparsers(dest="command", required=True)

    hash_parser = subcommands.add_parser("hash-denylist")
    hash_parser.add_argument("--denylist", type=Path, required=True)
    hash_parser.add_argument("--output", type=Path, required=True)
    hash_parser.set_defaults(handler=cmd_hash)

    scan_parser = subcommands.add_parser("scan")
    scan_parser.add_argument("--denylist", type=Path)
    scan_parser.add_argument("--hash-file", type=Path)
    scan_parser.add_argument("paths", nargs="+")
    scan_parser.set_defaults(handler=cmd_scan)

    git_parser = subcommands.add_parser("scan-git")
    git_parser.add_argument("--repository", type=Path, required=True)
    git_parser.add_argument("--denylist", type=Path)
    git_parser.add_argument("--hash-file", type=Path)
    git_parser.set_defaults(handler=cmd_scan_git)
    return result


def main() -> int:
    args = parser().parse_args()
    try:
        return args.handler(args)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"publication guard: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
