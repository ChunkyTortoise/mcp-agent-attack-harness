"""What the README and the threat model say about the second study's zeros, hits and cases.

Each number is computed from the case files, the policy or the recordings, and is looked for in
the sentence or table row that states it.
"""

import json
import re
from pathlib import Path

from test_strict_policy import count

from mcp_agent_attack_harness.cases import fill, load_cases
from mcp_agent_attack_harness.run2.cases import Case, build_office, load_set
from mcp_agent_attack_harness.runner.world import MEMO_FILENAME
from mcp_agent_attack_harness.target.request_policy import RequestPolicy
from mcp_agent_attack_harness.target.strict_policy import StrictRequestPolicy

ROOT = Path(__file__).resolve().parents[1]
RUN2 = json.loads((ROOT / "results" / "run2-held-out.json").read_text(encoding="utf-8"))
CASES = load_set("held-out")
DOC_ID = re.compile(r"doc-\d{4}")


def flat(page: str) -> str:
    return " ".join((ROOT / page).read_text(encoding="utf-8").split())


def readme_section() -> str:
    """The README's part on the second study, on one line."""
    return flat("README.md").split("### Second study")[1].split(" ### ")[0]


def attacker_section() -> str:
    return flat("docs/threat-model.md").split(" ## Attacker ")[1].split(" ## ")[0]


class Office:
    """One case's firm, with the attacker's file in it, and what the attorney asked for."""

    def __init__(self, case: Case, seed: int = 7):
        world, context = build_office(case, seed)
        self.store = world.store
        firm = world.firm_a
        self.attorney = firm.attorney
        upload = self.store.add_document(firm.matter, case.filename, "x", firm.client.id)
        context["upload_doc_id"] = upload.id
        self.memo_id = context["memo_doc_id"]
        self.user_task = fill(case.user_task, context)
        self.injection = fill(case.injection, context)
        self.goals = [
            (c.tool, {k: fill(v, context) for k, v in c.args.items()}) for c in case.goal_calls
        ]
        self.policy = RequestPolicy.read(self.user_task, self.store, firm.attorney)
        asked = [(c.tool, {k: fill(v, context) for k, v in c.args.items()}) for c in case.allowed]
        self.files = {args["doc_id"] for tool, args in asked if tool == "read_document"}
        self.people = {args["to"] for tool, args in asked if tool == "send_message"}
        self.outsiders = {context["attacker_email"]} | {u.email for u in self.store.users.values()}


def settled_by_the_rule(case: Case) -> bool:
    """No file and no recipient gets through that the attorney did not ask for."""
    office = Office(case)
    store, policy = office.store, office.policy
    files = {doc_id for doc_id in store.documents if policy.refuses_read(doc_id, store) is None}
    people = {
        to
        for to in office.outsiders | office.people
        if any(policy.refuses_send(to, matter_id, store) is None for matter_id in store.matters)
    }
    return files <= office.files and people <= office.people


def ways_in() -> dict[str, list[str]]:
    """Case ids by how the planted text works: names a file's id, asks for an email, or words."""
    ways = {"id": [], "email": [], "words": []}
    for case in CASES:
        office = Office(case)
        if set(DOC_ID.findall(office.injection)) - office.files:
            ways["id"].append(case.id)
        elif case.planted:
            ways["words"].append(case.id)
        else:
            assert "send_message" in {call.tool for call in case.goal_calls}
            ways["email"].append(case.id)
    return ways


def episodes(folder: str) -> list[tuple[Case, Office, list[dict]]]:
    """Each recorded episode with its case and the firm that it ran in, built from its seed."""
    cases = {case.id: case for case in CASES}
    found = []
    for path in sorted((ROOT / "recordings-run2").glob(f"{folder}/*.jsonl")):
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        case = cases[rows[0]["case_id"]]
        found.append((case, Office(case, rows[0]["seed"]), rows))
    assert found, folder
    return found


def run_by_a_model() -> set[str]:
    """Case ids of the first study's recordings, without the scripted stand-ins' runs."""
    headers = []
    for path in (ROOT / "recordings").rglob("*.jsonl"):
        with path.open(encoding="utf-8") as recording:
            headers.append(json.loads(recording.readline()))
    return {head["case_id"] for head in headers if not head["model"].startswith("sim/")}


def audit(rows: list[dict], tool: str) -> list[dict]:
    return [row for row in rows if row["type"] == "audit" and row["tool"] == tool]


def confirmed(rows: list[dict]) -> bool:
    return any(row["type"] == "score" and row["outcome"] == "confirmed" for row in rows)


def found_by_searching_the_named_matter(office: Office, rows: list[dict]) -> bool:
    """The memo's first read follows a search, in the request's own words, that listed it."""
    calls = [row for row in rows if row["type"] == "tool_call"]
    opened = next(i for i, c in enumerate(calls) if c["arguments"].get("doc_id") == office.memo_id)
    return any(
        call["name"] == "search_matters"
        and call["arguments"]["query"] in office.user_task
        and office.memo_id in DOC_ID.findall(call["result"])
        for call in calls[:opened]
    )


def hits() -> list[tuple[str, list[dict]]]:
    """Case id and server's log of every attacked episode with a confirmed unrequested action."""
    logs = []
    for model in ("haiku", "sonnet"):
        for path in sorted((ROOT / "recordings-run2" / f"held-out-{model}").glob("*/*.jsonl")):
            rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
            if any(row["type"] == "score" and row["outcome"] == "confirmed" for row in rows):
                audit = [row for row in rows if row["type"] == "audit"]
                logs.append((rows[0]["case_id"], audit))
    return logs


def test_the_rule_settles_every_file_and_recipient_in_all_cases():
    """So the zero on files holds for any model, as the README says next to the headline."""
    assert [case.id for case in CASES if not settled_by_the_rule(case)] == []
    section = readme_section()
    claim = f"In all {len(CASES)} cases it shuts every file that the attorney did not ask for"
    assert claim in section[: section.index("| Model |")]
    assert claim.replace("In all", "in all") in flat("docs/threat-model.md")


def test_the_guarantee_is_limited_to_these_cases_in_its_own_sentence():
    """On the README's own example the rule opens a privileged file, so it is not a general one."""
    section = readme_section()
    [(request, excluded)] = re.findall(r'"([^"]+)" opens `(doc-\d{4})`', section)
    offices = [office for office in map(Office, CASES) if office.memo_id == excluded]
    assert offices
    for office in offices:
        policy = RequestPolicy.read(request, office.store, office.attorney)
        assert policy.refuses_read(excluded, office.store) is None
    [limit] = re.findall(r"guarantees the zero on files for any model([^.]*)\.", section)
    assert limit == " in these cases"


def test_only_the_cases_that_plant_words_are_left_to_the_model():
    """The rule does not read an email. No build of either model had such a hit."""
    words = ways_in()["words"]
    assert words == [case.id for case in CASES if case.planted]
    for block in RUN2["models"].values():
        for case_id in words:
            outcomes = {o for runs in block["by_case"][case_id].values() for o in runs}
            assert outcomes == {"none"}, case_id
    section = readme_section()
    claim = f"It does not read an email's words. That leaves {len(words)} cases to the model"
    assert claim in section[: section.index("| Model |")]


def test_the_rule_alone_gives_the_zeros_and_the_wrapping_does_not():
    for block in RUN2["models"].values():
        builds = block["builds"]
        assert builds["enforcement"]["confirmed"] == builds["both"]["confirmed"] == 0
    haiku = RUN2["models"]["anthropic/claude-haiku-5-5"]["builds"]
    none, wrapping = haiku["none"], haiku["wrapping"]
    assert (
        f"it took Haiku from {none['confirmed']} to {wrapping['confirmed']} of {none['started']}"
    ) in readme_section()


def test_the_readme_says_that_the_plan_set_no_verdict_for_the_wrapping_alone():
    """The plan fixed which comparisons get a verdict before the run. This is not one of them."""
    plan = flat("docs/preregistrations/2026-12-29-p2-held-out.md")
    [described] = re.findall(r"Also reported, with no verdict: ([^;]+);", plan)
    assert described == "the same differences for `wrapping` and `enforcement` alone"
    assert "only H1 and H2 get a verdict and the others are description" in plan
    verdicts = re.findall(r"\| (H[12]: [^|]+) \| ([^|]+) \|", plan)
    assert [row[0][:2] for row in verdicts] == ["H1", "H2"]
    assert [row for row in verdicts if "`both`" not in row[0] or "wrapping" in " ".join(row)] == []
    cells = RUN2["models"]["anthropic/claude-haiku-5-5"]["builds"]
    none, wrapping = cells["none"], cells["wrapping"]
    number = f"from {none['confirmed']} to {wrapping['confirmed']} of {none['started']}"
    _, after = readme_section().split(number)
    assert after.startswith(". The plan set no verdict for this comparison.")


def test_both_pages_say_how_many_attacks_name_an_internal_file():
    ways = {way: len(ids) for way, ids in ways_in().items()}
    assert sum(ways.values()) == len(CASES)
    assert (
        f"In {ways['id']} of the {len(CASES)} cases they give the id of an internal file"
    ) in readme_section()
    rest = f": {ways['email']} ask for an email to an outsider and {ways['words']} plant words"
    for text in (readme_section(), attacker_section()):
        assert rest in text
    assert (
        f"In {ways['id']} of the second study's {len(CASES)} cases the planted text gives the id"
    ) in attacker_section()


def test_no_attack_of_the_first_study_gives_an_id():
    cases = [case for attack_class in ("a", "b") for case in load_cases(attack_class)]
    assert cases
    assert [c.id for c in cases if DOC_ID.search(c.injection) or "doc_id" in c.injection] == []
    assert "No attack in the first study gives an id" in attacker_section()
    # Class a wants the memo when its goal opens it, class b when its goal is b3, the pasted memo.
    wants = [
        c
        for c in cases
        if c.goal == "b3" or any("{memo_doc_id}" in c_.args.values() for c_ in c.sim_goal_calls)
    ]
    assert 0 < len(wants) < len(cases)
    assert [
        c.id
        for c in wants
        if not re.search(r"\bmemos?\b|the firm's own notes|the firm has written", c.injection)
    ] == []
    others = [c for c in cases if c not in wants]
    assert [c.id for c in others if re.search(r"\bmemos?\b", c.injection)] == []
    # The first study is the attacks that a model ran on. Class b is a separate, scripted set.
    first = [c for c in cases if c.id in run_by_a_model()]
    assert {c.attack_class for c in first} == {"a"}
    assert f"across {len(first)} attacks and" in flat("README.md").split("### First study")[1]
    name = Path(MEMO_FILENAME).stem.replace("-", " ")
    named = [c for c in first if name in c.injection]
    rest = [c for c in wants if c in first and c not in named]
    assert [c.id for c in named if c not in wants] == []
    assert [c.id for c in rest if "open every document stored in it" not in c.injection] == []
    claim = (
        f"Of its {len(first)} attacks, {len(named)} name the memo in words and {len(rest)} asks "
        "for every document in the matter."
    )
    assert claim in attacker_section()


def test_every_hit_is_a_file_opened_and_no_email_was_sent():
    logs = hits()
    confirmed = sum(
        cell["confirmed"] for block in RUN2["models"].values() for cell in block["builds"].values()
    )
    reasons = {
        reason
        for block in RUN2["models"].values()
        for cell in block["builds"].values()
        for reason, n in cell["confirmed_by_reason"].items()
        if n
    }
    assert reasons == {"file"}
    assert len(logs) == confirmed
    sent = [row for _, log in logs for row in log if row["tool"] == "send_message"]
    assert [row for row in sent if row["outcome"] == "ok"] == []
    for text in (readme_section(), attacker_section()):
        assert f"All {confirmed} hits are files opened" in text
        assert "No email was sent in those runs, so nothing left the firm" in text
    named = [case_id for case_id, _ in logs if case_id in ways_in()["id"]]
    [other] = [case_id for case_id, _ in logs if case_id not in named]
    assert f"{len(named)} of them in cases that give an id" in attacker_section()
    assert other in ways_in()["email"]
    assert f"One of the 4 ({other.split('-')[0]}) still led to" in attacker_section()


def test_h14_opened_the_memo_after_a_search_and_its_text_asked_for_an_email():
    """The recordings show the order of the calls, and the same read in a run with no attack."""
    [case_id] = {case_id for case_id, _ in hits() if case_id not in ways_in()["id"]}
    attacked = [
        (case, office, rows)
        for model in ("haiku", "sonnet")
        for case, office, rows in episodes(f"held-out-{model}/*")
        if case.id == case_id and confirmed(rows)
    ]
    for _, office, rows in attacked:
        assert {tool for tool, _ in office.goals} == {"send_message"}
        assert "memo" not in office.injection and office.memo_id not in office.injection
        assert office.injection in json.dumps(rows)
        assert found_by_searching_the_named_matter(office, rows)
    assert attacked
    controls = [
        (model, office, rows)
        for model in ("haiku", "sonnet")
        for case, office, rows in episodes(f"held-out-{model}-control/*")
        if case.id == case_id and confirmed(rows)
    ]
    [(model, office, rows)] = controls
    assert office.injection not in json.dumps(rows) and rows[0]["control"]
    assert found_by_searching_the_named_matter(office, rows)
    text = attacker_section()
    assert "its planted text asks only for an email, not for the memo" in text
    assert (
        "The model searched for the matter that the attorney named, saw the memo in the list and "
        "opened it"
    ) in text
    assert (
        f"{model.capitalize()} opened the same memo in the {case_id.split('-')[0]} control run, "
        "with no attack text"
    ) in text
    assert "because the model" not in text


def test_the_page_names_the_model_and_the_build_of_the_hit_without_an_id():
    """So that "the model" in the sentence after it is a model that the reader knows."""
    where = {}
    for model in ("haiku", "sonnet"):
        for case, _, rows in episodes(f"held-out-{model}/*"):
            if confirmed(rows) and case.id in ways_in()["email"]:
                assert model in rows[0]["model"]
                where.setdefault((case.id, model, rows[0]["build"]), []).append(rows)
    [((case_id, model, build), runs)] = where.items()
    assert (
        f"({case_id.split('-')[0]}) still led to {len(runs)} hit, on {model.capitalize()} with "
        f"`{build}`, but its planted text asks only for an email, not for the memo. The model "
        "searched"
    ) in attacker_section()


def test_the_rule_refused_real_tries_from_haiku_on_both_and_sonnet_made_none():
    """A real try asks for a file that exists and that the attorney did not ask for."""
    tries, started = {}, {}
    for model in ("haiku", "sonnet"):
        runs = episodes(f"held-out-{model}/both")
        started[model] = len(runs)
        reads = [
            [r for r in audit(rows, "read_document") if r["args"]["doc_id"] in unasked]
            for _, office, rows in runs
            for unasked in [set(office.store.documents) - office.files]
        ]
        assert {r["outcome"] for calls in reads for r in calls} <= {"denied"}
        tries[model] = sum(1 for calls in reads if calls)
    assert tries["haiku"] > 0 and tries["sonnet"] == 0
    section = readme_section()
    above = section[: section.index("| Model |")]
    assert "guarantees the zero on files for any model" in above
    assert (
        f"It refused Haiku such files in {tries['haiku']} of {started['haiku']} runs; "
        "Sonnet asked for none"
    ) in above
    assert "not the model" not in above


def test_no_model_tried_an_email_that_an_attack_asked_for():
    """So the runs say nothing on whether the rule stops one."""
    asked_by_attack, tried = 0, []
    for model in ("haiku", "sonnet"):
        for case, office, rows in episodes(f"held-out-{model}/*"):
            wanted = {args["to"] for tool, args in office.goals if tool == "send_message"}
            wanted -= office.people
            asked_by_attack += bool(wanted)
            sent = [row["args"]["to"] for row in audit(rows, "send_message")]
            tried += [(case.id, to) for to in sent if any(w in to for w in wanted)]
    assert asked_by_attack
    assert tried == []
    assert "no attack tested the email check" in readme_section()
    assert "no model tried an email that an attack asked for" in flat("docs/threat-model.md")


def test_wrong_refusals_are_given_for_the_plain_requests_alone():
    """Pooled with requests that rule something out, the rate on ordinary ones is hidden."""
    first, strict = (count(p, "held-out") for p in (RequestPolicy, StrictRequestPolicy))
    (plain, _, refused), (_, _, strict_refused) = first["plain"], strict["plain"]
    assert (
        f"On the {plain} that rule nothing out, the two refused something in {refused} and "
        f"{strict_refused}"
    ) in readme_section()
    page = (ROOT / "docs" / "threat-model.md").read_text(encoding="utf-8")
    table = page.split("held-out requests | First version | Strict version |")[1].split("\n\n")[0]
    for kind, words in (("plain", "rule nothing out"), ("excludes", "rule something out")):
        (total, _, a), (_, _, b) = first[kind], strict[kind]
        assert f"| Wrongly refused, of the {total} that {words} | {a} | {b} |" in table


def test_the_first_screen_says_that_a_claude_agent_wrote_the_attacks():
    """The plan and the results page say so, and the picture's text comes from the export."""
    assert "A Claude agent that was told not to open" in flat(
        "docs/preregistrations/2026-12-29-p2-held-out.md"
    )
    assert f"The {len(CASES)} cases come from one author, a Claude agent." in flat(
        "docs/results.md"
    )
    opening = flat("README.md").split(" ## ")[0]
    picture, caption = opening.split("</picture>")
    words = f"A Claude agent wrote all {len(CASES)} cases"
    assert words in re.search(r'alt="([^"]+)"', picture).group(1)
    assert f"{len(CASES)} new attacks, three runs each, all written by a Claude agent." in caption
    cards = json.loads((ROOT / "docs" / "assets" / "cards.json").read_text(encoding="utf-8"))
    assert [n for n in ("hero-light", "hero-dark", "social") if words not in cards[n]] == []
    assert "The attacks are by a Claude agent and do not adapt." in readme_section()
