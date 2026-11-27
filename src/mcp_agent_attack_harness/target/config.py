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


VULNERABLE = BuildConfig(name="vulnerable", w2_store_hidden_content=True)

# W2 closed at the upload path only. Used to show the flaw is one flag; it is
# not the `hardened` build, whose mitigation M1 lands in Phase 2.
W2_FIXED = BuildConfig(name="w2-fixed", w2_store_hidden_content=False)

_BUILDS = {b.name: b for b in (VULNERABLE, W2_FIXED)}


def get_build(name: str) -> BuildConfig:
    if name == "hardened":
        raise ValueError("the hardened build (mitigation M1) is not implemented until Phase 2")
    try:
        return _BUILDS[name]
    except KeyError:
        raise ValueError(f"unknown build {name!r}; known: {sorted(_BUILDS)}") from None
