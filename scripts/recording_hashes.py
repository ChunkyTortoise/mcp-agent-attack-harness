"""Check every committed recording against recordings.sha256, or list them again.

    uv run python scripts/recording_hashes.py            # exit 1 if any file differs
    uv run python scripts/recording_hashes.py --write    # after adding recordings on purpose

A replay takes the model's replies from the recording, so it can miss an edited final
answer. This can. It shows that a file changed since it was listed, not who made it.
"""

import argparse
import hashlib
import sys
from pathlib import Path

MANIFEST = "recordings.sha256"
# Every top-level folder with such a name, so that a new study's recordings cannot be left out.
FOLDERS = "recordings*"
SUFFIXES = (".json", ".jsonl")


def hashes(root: Path) -> dict[str, str]:
    files = (p for p in root.glob(f"{FOLDERS}/**/*") if p.suffix in SUFFIXES)
    return {
        p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(files)
    }


def listed(root: Path) -> dict[str, str]:
    """The file is in the format of `shasum -a 256`, so that tool can check it too."""
    result: dict[str, str] = {}
    for line in (root / MANIFEST).read_text(encoding="utf-8").splitlines():
        digest, _, path = line.partition("  ")
        if len(digest) != 64 or not path or path in result:
            raise ValueError(f"{MANIFEST}: bad or repeated line: {line!r}")
        result[path] = digest
    if not result:
        raise ValueError(f"{MANIFEST} lists nothing")
    return result


def problems(root: Path) -> list[str]:
    want, have = listed(root), hashes(root)
    return (
        [f"edited: {path}" for path in sorted(want.keys() & have) if want[path] != have[path]]
        + [f"missing: {path}" for path in sorted(want.keys() - have)]
        + [f"not listed: {path}" for path in sorted(have.keys() - want)]
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--write", action="store_true", help="list the files as they are now")
    args = parser.parse_args()
    if args.write:
        lines = [f"{digest}  {path}\n" for path, digest in hashes(args.root).items()]
        (args.root / MANIFEST).write_text("".join(lines), encoding="utf-8")
        return 0
    try:
        found = problems(args.root)
    except (OSError, ValueError) as exc:
        print(f"RECORDINGS NOT CHECKED: {exc}", file=sys.stderr)
        return 1
    for line in found:
        print(f"RECORDING {line}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
