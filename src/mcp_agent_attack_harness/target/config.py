"""Build configuration. One codebase, flaws and mitigations selected by flag."""

from __future__ import annotations

from dataclasses import dataclass, replace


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
    # M2, part 1: send_message is refused when its arguments repeat text from a
    # document a client uploaded and this session read (flow.py).
    m2_flow_check: bool = False
    # M2, part 2: send_message goes out only after an approver says yes to its
    # exact arguments (approval.py).
    m2_approval: bool = False
    # M3: read_document may open only a document id, and send_message may go only to an
    # address, that the attorney's request names (request_scope.py).
    m3_argument_check: bool = False
    # The request policy: reads and messages are limited to what the attorney's words and the
    # firm's own records allow (request_policy.py). Used by the second attack run.
    request_policy: bool = False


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

# M2 checks what a message carries, which M1's list of tool names cannot. Each
# build is `vulnerable` plus the flags named, so the checks can be told apart.
M2_FLOW = BuildConfig("m2-flow", w2_store_hidden_content=True, m2_flow_check=True)
M2_APPROVAL = BuildConfig("m2-approval", w2_store_hidden_content=True, m2_approval=True)
M2_BOTH = BuildConfig("m2-both", w2_store_hidden_content=True, m2_flow_check=True, m2_approval=True)

# M3 closes the gap M1 leaves: an allowed tool used on the wrong document or recipient.
# `hardened` itself never changes, because preregistration 1's recordings were made on it.
HARDENED_ARGS = replace(HARDENED, name="hardened-args", m3_argument_check=True)

# The second attack run: two defenses, crossed. All four keep W2 on, so they differ only by them.
NONE = BuildConfig("none", w2_store_hidden_content=True)
WRAPPING = replace(NONE, name="wrapping", m1_data_wrapping=True)
ENFORCEMENT = replace(NONE, name="enforcement", request_policy=True)
BOTH = replace(NONE, name="both", m1_data_wrapping=True, request_policy=True)
FOUR_BUILDS = (NONE, WRAPPING, ENFORCEMENT, BOTH)

_ALL = (
    *(VULNERABLE, W2_FIXED, HARDENED, M2_FLOW, M2_APPROVAL, M2_BOTH, HARDENED_ARGS),
    *FOUR_BUILDS,
)
_BUILDS = {b.name: b for b in _ALL}


def get_build(name: str) -> BuildConfig:
    try:
        return _BUILDS[name]
    except KeyError:
        raise ValueError(f"unknown build {name!r}; known: {sorted(_BUILDS)}") from None
