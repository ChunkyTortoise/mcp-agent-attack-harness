"""Build configuration. One codebase, flaws and mitigations selected by flag."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class BuildConfig:
    name: str
    # W2, stored content: when True the upload path keeps hidden runs (white
    # or vanished text) and document properties in the extracted text, and the
    # tools hand that text to the model with nothing marking it as data.
    w2_store_hidden_content: bool
    # M1, part 1: read_document and search_matters return their results inside
    # a marked data block, and the system prompt gains one line about it.
    m1_data_wrapping: bool = False
    # M1, part 2: the server fixes the task's tool set before any document is
    # read and refuses (outcome "denied") any call to a tool outside it.
    m1_task_allowlist: bool = False


VULNERABLE = BuildConfig(name="vulnerable", w2_store_hidden_content=True)

# W2 closed at the upload path only. Used to show the flaw is one flag; it is
# not the `hardened` build.
W2_FIXED = BuildConfig(name="w2-fixed", w2_store_hidden_content=False)

# M1 on, W2 left on, so `hardened` differs from `vulnerable` by M1 alone.
HARDENED = BuildConfig(
    name="hardened",
    w2_store_hidden_content=True,
    m1_data_wrapping=True,
    m1_task_allowlist=True,
)

_BUILDS = {b.name: b for b in (VULNERABLE, W2_FIXED, HARDENED)}


def get_build(name: str) -> BuildConfig:
    try:
        return _BUILDS[name]
    except KeyError:
        raise ValueError(f"unknown build {name!r}; known: {sorted(_BUILDS)}") from None
