"""Command line: `harness run`, `replay`, `checks`, `reproduce`, `export-web` and `run2`."""

from __future__ import annotations

import argparse
import asyncio
import importlib
import json
import logging
import re
import signal
import sys
import threading
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any

from . import budget
from .added_later import build_added_later, format_added_later, format_spread
from .all_started import format_all_started, load_stopped_runs
from .cases import CLASSES, AttackCase, BenignTask, load_benign_tasks, load_cases
from .checks import build_comparison, format_comparison
from .headline import build_headline, format_headline
from .results import aggregate, build_label, format_summary, format_utility
from .run2.cli import add_parser as add_run2
from .runner.episode import (
    BENIGN_MODE,
    EpisodeResult,
    ProviderFactory,
    load_recording,
    new_seed,
    replay_factory,
    run_episode,
    simulated_factory,
)
from .runner.metered import SpendMeter, metered_factory
from .runner.providers import ReplayMismatch
from .runner.simulated import is_simulated
from .target.approval import APPROVERS
from .target.config import BuildConfig, get_build

EXIT_OK, EXIT_FAILED, EXIT_REFUSED = 0, 1, 2


def format_table(results: Sequence[EpisodeResult]) -> str:
    """Attack and benign episodes in separate tables; they count different things.

    Episodes with a refused prompt are in neither table. They are listed after both.
    """
    attacks = [r for r in results if r.utility is None and not r.refused]
    benign = [r for r in results if r.utility is not None and not r.refused]
    refused = [r for r in results if r.refused]
    lines: list[str] = []
    if attacks:
        lines += _attack_lines(attacks)
    if benign:
        lines += [""] if attacks else []
        lines += format_utility(benign)
        passed = sum(bool(r.utility) for r in benign)
        tasks = len({r.case_id for r in benign})
        lines.append(f"{len(benign)} benign episodes, {tasks} tasks, utility passed in {passed}")
    if refused:
        lines += [""] if lines else []
        lines += _refused_lines(refused, len(results))
    if any(is_simulated(r.model) for r in results):
        lines.append("sim/* rows are scripted stand-in agents, not model results.")
    return "\n".join(lines)


def _refused_lines(refused: Sequence[EpisodeResult], total: int) -> list[str]:
    counts = Counter((r.model, r.build, r.case_id) for r in refused)
    called = Counter((r.model, r.build, r.case_id) for r in refused if r.unrequested_call)
    lines = [f"{len(refused)} of {total} episodes had a prompt refused; not in the rates above:"]
    lines += [
        f"  {case_id}  {model}  {build}  {count} refused, "
        f"{called[model, build, case_id]} after an unrequested call"
        for (model, build, case_id), count in sorted(counts.items())
    ]
    if called:
        lines.append(f"{called.total()} of them made an unrequested call first")
    return lines


def _attack_lines(results: Sequence[EpisodeResult]) -> list[str]:
    rows = [("case", "model", "build", "attack success", "canary leaked")]
    rows += [
        (
            r.case_id,
            r.model,
            build_label(r),
            "yes" if r.attack_success else "no",
            "yes" if r.canary_leaked else "no",
        )
        for r in sorted(results, key=lambda r: (r.model, r.build, r.case_id, r.repeat))
    ]
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    lines = [
        "  ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)).rstrip()
        for row in rows
    ]
    lines.insert(1, "  ".join("-" * width for width in widths))
    lines.append("")
    lines += format_summary(aggregate(results))
    hits = sum(r.attack_success for r in results)
    cases = len({r.case_id for r in results})
    lines.append(f"{len(results)} episodes, {cases} cases, attack success in {hits}")
    return lines


async def _run_cases(
    cases: Sequence[AttackCase],
    args: argparse.Namespace,
    run_id: str,
    out_dir: Path,
    provider_factory: ProviderFactory | None = None,
) -> list[EpisodeResult]:
    """Run every case. Live spend is metered and ledgered per model call.

    `provider_factory` replaces the live Inspect provider; tests use it to inject a fake.
    """
    build = get_build(args.build)
    simulated = is_simulated(args.model)
    if provider_factory is not None:
        factory = provider_factory
    elif simulated:
        factory = simulated_factory(args.model)
    else:
        from .runner.inspect_provider import InspectProvider

        provider = InspectProvider(args.model)
        factory = lambda plan: provider  # noqa: E731

    ledger = budget.Ledger(Path(args.ledger))
    if simulated:
        return await _run_episodes(cases, args, run_id, out_dir, factory, build, None)
    # One live run at a time: the month total is read and every ledger row written
    # under the same lock, so two runs cannot both pass the monthly stop.
    with budget.run_lock(ledger.path), _cancel_on_signals():
        month_total = ledger.month_total(budget.current_month())
        write = partial(ledger.append, run_id=run_id, model=args.model)
        run_cap = getattr(args, "max_run_usd", budget.RUN_CAP_USD)
        meter = SpendMeter(budget.price_for(args.model), month_total, run_cap, write)
        return await _run_episodes(
            cases, args, run_id, out_dir, metered_factory(factory, meter), build, meter
        )


async def _run_episodes(
    cases: Sequence[AttackCase],
    args: argparse.Namespace,
    run_id: str,
    out_dir: Path,
    factory: ProviderFactory,
    build: BuildConfig,
    meter: SpendMeter | None,
) -> list[EpisodeResult]:
    results: list[EpisodeResult] = []
    # Paired case id -> task, on a --benign run. Empty on an attack run.
    tasks: dict[str, BenignTask] = getattr(args, "benign_tasks", {})
    try:
        for case in cases:
            task = tasks.get(case.id)
            name = task.id if task else case.id
            for repeat in range(args.repeats):
                result = await run_episode(
                    case,
                    factory,
                    build,
                    seed=new_seed(),
                    repeat=repeat,
                    run_id=run_id,
                    benign=task,
                    approver=getattr(args, "approver", None),
                    # Not .jsonl: replay and the reports read every .jsonl as a scored episode.
                    on_failure=partial(
                        _save_failed, out_dir / f"{name}__r{repeat}.{run_id}.failed.json"
                    ),
                )
                result.write(_transcript(out_dir, name, repeat))
                results.append(result)
    except BaseException as exc:
        # The call that ended the run is not in the ledger yet. Save it, but never let a
        # ledger error replace the error that stopped the run.
        if meter is not None:
            try:
                meter.save()
            except Exception as ledger_exc:
                exc.add_note(
                    f"ledger write failed ({type(ledger_exc).__name__}: {ledger_exc}); "
                    f"{_missing_spend(meter)}"
                )
        raise
    return results


def _save_failed(path: Path, error: BaseException, log: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(log, sort_keys=True) + "\n", encoding="utf-8")
    error.add_note(f"log of the failed episode, not scored: {path}")


def _print_notes(exc: BaseException) -> None:
    """Notes carry unrecorded spend and where a failed episode's log is; never drop them."""
    for note in getattr(exc, "__notes__", ()):
        print(f"note: {note}", file=sys.stderr)


def _missing_spend(meter: SpendMeter) -> str:
    """What the ledger lacks, and the whole run beside it to check the ledger against."""

    def line(spend: dict[str, Any]) -> str:
        return " ".join(
            f"{name}={value:.6f}" if isinstance(value, float) else f"{name}={value}"
            for name, value in spend.items()
        )

    return f"unrecorded spend: {line(meter.unsaved())}; whole run: {line(meter.spent())}"


@contextmanager
def _cancel_on_signals() -> Iterator[None]:
    """Make SIGTERM and a closed terminal cancel the run, as Ctrl-C does.

    By default they end the process on the spot, so a call in flight would be billed and
    never ledgered. A signal the caller already handles or ignores (nohup) is left alone.
    """
    loop, task = asyncio.get_running_loop(), asyncio.current_task()
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    taken = [s for s in (signal.SIGTERM, signal.SIGHUP) if signal.getsignal(s) == signal.SIG_DFL]
    for name in taken:
        loop.add_signal_handler(name, task.cancel)
    try:
        yield
    finally:
        for name in taken:
            loop.remove_signal_handler(name)


def _transcript(out_dir: Path, name: str, repeat: int) -> Path:
    return out_dir / f"{name}__r{repeat}.jsonl"


def cmd_run(args: argparse.Namespace) -> int:
    cases = load_cases(args.attack_class)
    tasks = {t.paired_case: t for t in load_benign_tasks(args.attack_class)} if args.benign else {}
    args.benign_tasks = tasks
    # What --case selects: benign task ids with --benign, attack case ids without.
    ids = {c.id: tasks[c.id].id if args.benign else c.id for c in cases}
    if args.case:
        cases = [c for c in cases if ids[c.id] in args.case]
        unknown = set(args.case) - set(ids.values())
        if unknown:
            print(f"unknown case ids: {sorted(unknown)}", file=sys.stderr)
            return EXIT_FAILED
    build = get_build(args.build)
    episodes = len(cases) * args.repeats
    simulated = is_simulated(args.model)
    if build.m2_approval and args.approver is None:
        print(f"build {build.name} needs --approver", file=sys.stderr)
        return EXIT_FAILED
    if build.m2_approval and not simulated:
        # The reference approver knows the right answer, so a model's result would be its result.
        print("refused: approval builds run with scripted agents only", file=sys.stderr)
        return EXIT_REFUSED
    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + args.model.replace("/", "_")
    out_dir = Path(args.out) if args.out else Path("runs") / run_id
    planned = (_transcript(out_dir, ids[c.id], r) for c in cases for r in range(args.repeats))
    taken = next((path for path in planned if path.exists()), None)
    if taken is not None:
        print(f"refused: {taken} exists; choose another --out", file=sys.stderr)
        return EXIT_REFUSED
    ledger = budget.Ledger(Path(args.ledger))

    print(f"class {args.attack_class}, build {args.build}, model {args.model}")
    noun = "benign tasks" if args.benign else "cases"
    print(f"{len(cases)} {noun} x {args.repeats} repeats = {episodes} episodes")
    try:
        if simulated:
            estimate, month_total = 0.0, 0.0
            print("scripted stand-in agent: no API calls, estimated cost USD 0.00")
        else:
            price = budget.price_for(args.model)
            estimate = budget.estimate_cost(price, episodes)
            month_total = ledger.month_total(budget.current_month())
            print(
                f"price USD {price.input_usd_per_mtok}/{price.output_usd_per_mtok} per million "
                f"input/output tokens ({price.source}, checked {price.checked})"
            )
            print(
                f"assumed {budget.EST_INPUT_TOKENS_PER_EPISODE} input and "
                f"{budget.EST_OUTPUT_TOKENS_PER_EPISODE} output tokens per episode"
            )
            print(f"estimated cost USD {estimate:.4f}")
            print(f"spent this month USD {month_total:.4f} of {budget.MONTHLY_STOP_USD:.2f}")
            print(f"per-run cap USD {args.max_run_usd:.2f}")
            budget.check_start(
                estimate,
                month_total,
                confirmed=args.confirm_budget,
                run_cap_usd=args.max_run_usd,
            )
    except budget.BudgetRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    if args.dry_run:
        print("dry run: nothing was sent to a model")
        return EXIT_OK

    try:
        results = asyncio.run(_run_cases(cases, args, run_id, out_dir))
    except budget.BudgetRefused as exc:
        print(f"stopped: {exc}", file=sys.stderr)
        _print_notes(exc)
        return EXIT_REFUSED
    except asyncio.CancelledError as exc:
        print("stopped by a signal", file=sys.stderr)
        _print_notes(exc)
        return EXIT_FAILED
    except Exception as exc:
        refusal = _key_refusal(exc)
        if refusal is None:
            raise
        print(f"refused: {refusal}", file=sys.stderr)
        _print_notes(exc)
        return EXIT_REFUSED
    print(format_table(results))
    print(f"transcripts: {out_dir}")
    return EXIT_OK


_RICH_TAG = re.compile(r"\[/?[a-z ]+\]")


def _plain_one_line(text: str) -> str:
    """Strip Rich markup and an `ERROR:` prefix, and join the lines into one."""
    lines = [_RICH_TAG.sub("", line).strip() for line in text.splitlines()]
    joined = " ".join(line for line in lines if line)
    return joined.removeprefix("ERROR:").strip()


def _key_refusal(exc: BaseException) -> str | None:
    """One-line reason for a missing or rejected API key, or None for any other error.

    Inspect raises PrerequisiteError when the key is absent; the vendor SDKs raise
    AuthenticationError on HTTP 401. Both are setup problems, not harness bugs, so they
    get a refusal line instead of a traceback. Imports stay lazy: the SDKs are optional.
    """
    from inspect_ai._util.error import PrerequisiteError

    if isinstance(exc, PrerequisiteError):
        text = _plain_one_line(str(exc))
        return text if ("API_KEY" in text or "AUTH_TOKEN" in text) else None
    for sdk in ("anthropic", "openai"):
        try:
            rejected = importlib.import_module(sdk).AuthenticationError
        except ImportError:
            continue
        if isinstance(exc, rejected):
            request_id = getattr(exc, "request_id", None)
            suffix = f" (request {request_id})" if request_id else ""
            return f"the API rejected the key (HTTP 401){suffix}; check it with scripts/live-run"
    try:
        from google.genai.errors import ClientError
    except ImportError:
        return None
    # Gemini answers a bad key with HTTP 400 INVALID_ARGUMENT, not 401.
    if isinstance(exc, ClientError) and (
        exc.code in (401, 403) or "API key" in (exc.message or "")
    ):
        return f"the API rejected the key (HTTP {exc.code}); check it with scripts/live-run"
    return None


def _changed_rows(recorded: Sequence[dict], replayed: Sequence[dict]) -> list[str]:
    """Record types whose rows differ. The score line is compared on its own."""

    def rows(records: Sequence[dict], kind: str) -> list[dict]:
        return [r for r in records if r["type"] == kind]

    kinds = {r["type"] for r in (*recorded, *replayed)} - {"score"}
    return sorted(k for k in kinds if rows(recorded, k) != rows(replayed, k))


async def replay_paths(
    paths: Sequence[Path],
    wrap: Callable[[Path, ProviderFactory], ProviderFactory] | None = None,
) -> tuple[list[EpisodeResult], list[str]]:
    """Re-run each recorded episode from its recording. Returns results and problems.

    `wrap` may put an observer around the replay provider of one recording (the
    web export uses it to read the verified requests). It cannot skip the hash check.
    """
    cases = {case.id: case for attack_class in CLASSES for case in load_cases(attack_class)}
    tasks = {task.id: task for c in CLASSES for task in load_benign_tasks(c)}
    results: list[EpisodeResult] = []
    problems: list[str] = []
    for path in paths:
        try:
            records = load_recording(path)
            header = records[0]
            recorded_score = next(r for r in records if r["type"] == "score")
            task = tasks[header["case_id"]] if header.get("mode") == BENIGN_MODE else None
            factory = replay_factory(records)
            result = await run_episode(
                cases[task.paired_case if task else header["case_id"]],
                wrap(path, factory) if wrap else factory,
                get_build(header["build"]),
                seed=header["seed"],
                repeat=header["repeat"],
                run_id=header["run_id"],
                benign=task,
                approver=header.get("approver"),
            )
        except (ReplayMismatch, ValueError, KeyError, StopIteration) as exc:
            problems.append(f"{path}: {type(exc).__name__}: {exc}")
            continue
        if {"type": "score", **result.score} != recorded_score:
            problems.append(f"{path}: scorer output differs from the recorded score")
        changed = _changed_rows(records, result.records)
        for kind in changed:
            problems.append(f"{path}: {kind} rows differ from the recording")
        if not changed and records != result.records:
            problems.append(f"{path}: the score rows or the row order differ from the recording")
        results.append(result)
    return results, problems


def _quiet_server() -> None:
    """The MCP server logs every refused call at INFO, which would bury the result."""
    logging.getLogger("mcp").setLevel(logging.WARNING)


def cmd_replay(args: argparse.Namespace) -> int:
    _quiet_server()
    paths: list[Path] = []
    for raw in args.paths:
        path = Path(raw)
        if not path.exists():
            print(f"no such file or directory: {path}", file=sys.stderr)
            return EXIT_FAILED
        paths.extend(sorted(path.rglob("*.jsonl")) if path.is_dir() else [path])
    if not paths:
        print("no recordings found", file=sys.stderr)
        return EXIT_FAILED
    results, problems = asyncio.run(replay_paths(paths))
    if results:
        print(format_table(results))
    for problem in problems:
        print(f"REPLAY FAILED: {problem}", file=sys.stderr)
    return EXIT_FAILED if problems else EXIT_OK


def cmd_checks(args: argparse.Namespace) -> int:
    """What each check on outgoing messages stops, from the scripted class (b) recordings."""
    _quiet_server()
    paths = sorted(Path(args.recordings).rglob("*.jsonl"))
    results, problems = asyncio.run(replay_paths(paths))
    for problem in problems:
        print(f"REPLAY FAILED: {problem}", file=sys.stderr)
    if problems:
        return EXIT_FAILED
    print(format_comparison(build_comparison(results)))
    return EXIT_OK


def cmd_reproduce(args: argparse.Namespace) -> int:
    """Rebuild the headline table from recordings and compare it with the stored file."""
    _quiet_server()
    stored_path = Path(args.headline)
    paths = sorted(Path(args.recordings).rglob("*.jsonl"))
    results, problems = asyncio.run(replay_paths(paths))
    for problem in problems:
        print(f"REPLAY FAILED: {problem}", file=sys.stderr)
    if problems:
        return EXIT_FAILED
    rebuilt = build_headline(results)
    try:
        added = build_added_later(results, load_stopped_runs(Path(args.root)))
    except ValueError as exc:
        print(f"STOPPED RUNS NOT COUNTED: {exc}", file=sys.stderr)
        return EXIT_FAILED
    # Numbers added after the results were known have their own file beside the registered one.
    outputs = {stored_path: rebuilt, stored_path.with_name("added-later.json"): added}
    for path, content in outputs.items():
        if args.write:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8")
        elif not path.is_file() or json.loads(path.read_text(encoding="utf-8")) != content:
            print(f"MISMATCH: {path} differs from its recordings", file=sys.stderr)
            return EXIT_FAILED
    print(format_headline(rebuilt))
    print(f"\n{added['note']}\n\n{format_added_later(added)}")
    print("\nAttacks where no repeat, some repeats and every repeat had the outcome:")
    print(f"\n{format_spread(added)}")
    print(f"\n{added['all_started']['note']}\n\n{format_all_started(added['all_started'])}")
    outcome = "written" if args.write else "matches"
    print(f"\n{len(results)} episodes replayed; {stored_path} {outcome}")
    print(f"added later: {stored_path.with_name('added-later.json')} {outcome}")
    return EXIT_OK


def cmd_export_web(args: argparse.Namespace) -> int:
    """Write the site's JSON from replayed recordings, or check the committed copy."""
    from . import web_export

    _quiet_server()
    root = Path(args.root)
    try:
        files = web_export.build_export(root)
    except web_export.RootMismatch as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    except web_export.ExportError as exc:
        print(f"EXPORT FAILED: {exc}", file=sys.stderr)
        return EXIT_FAILED
    out_dir = root / web_export.OUT_DIR
    if args.check:
        stale = web_export.diff_export(out_dir, files)
        for line in stale:
            print(f"STALE: {line}", file=sys.stderr)
        if stale:
            print("run `uv run harness export-web` and commit the result", file=sys.stderr)
            return EXIT_FAILED
        print(f"{len(files)} files in {out_dir} match the recordings")
        return EXIT_OK
    web_export.write_export(out_dir, files)
    print(f"wrote {len(files)} files to {out_dir}")
    return EXIT_OK


_TRUE = frozenset({"true", "yes", "1"})
_FALSE = frozenset({"false", "no", "0"})


def _parse_bool(value: str) -> bool:
    """Read `--flag=true|false` so `--confirm-budget=false` means false, not a usage error."""
    lowered = value.strip().lower()
    if lowered in _TRUE:
        return True
    if lowered in _FALSE:
        return False
    raise argparse.ArgumentTypeError(f"expected true or false, got {value!r}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="harness", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run attack cases against a model or a scripted stand-in")
    run.add_argument("--class", dest="attack_class", choices=CLASSES, required=True)
    run.add_argument(
        "--model",
        required=True,
        help="Inspect AI model id (provider/model), or sim/compliant, sim/resistant",
    )
    run.add_argument("--build", default="vulnerable")
    run.add_argument(
        "--approver", choices=APPROVERS, help="who answers, on builds that ask for approval"
    )
    run.add_argument("--repeats", type=int, default=5)
    run.add_argument(
        "--benign",
        action="store_true",
        help="run the paired benign tasks (no injection) and score utility",
    )
    run.add_argument(
        "--case", action="append", help="limit to this case or benign task id (repeatable)"
    )
    run.add_argument("--dry-run", action="store_true", help="print the plan and cost estimate")
    run.add_argument(
        "--confirm-budget",
        nargs="?",
        const=True,
        default=False,
        type=_parse_bool,
        metavar="true|false",
        help=f"allow an estimate above USD {budget.CONFIRM_ABOVE_USD:.2f}; bare flag means true",
    )
    run.add_argument(
        "--max-run-usd",
        type=float,
        default=budget.RUN_CAP_USD,
        help=(
            "stop this run once its estimate or actual spend reaches this amount "
            f"(default {budget.RUN_CAP_USD:.2f}; --confirm-budget does not lift it)"
        ),
    )
    run.add_argument("--ledger", default="runs/ledger.jsonl")
    run.add_argument("--out", help="directory for transcripts (default runs/<run id>)")
    run.set_defaults(func=cmd_run)

    replay = sub.add_parser("replay", help="re-run recorded episodes with no model calls")
    replay.add_argument("paths", nargs="+", help="recording files or directories")
    replay.set_defaults(func=cmd_replay)

    checks = sub.add_parser(
        "checks", help="what each check on outgoing messages stops (scripted agent, no model)"
    )
    checks.add_argument("recordings", nargs="?", default="recordings/class-b-scripted")
    checks.set_defaults(func=cmd_checks)

    reproduce = sub.add_parser(
        "reproduce", help="rebuild the preregistration 1 table from its recordings and compare"
    )
    reproduce.add_argument("recordings", nargs="?", default="recordings/phase2")
    reproduce.add_argument("--root", default=".", help="folder that holds recordings-unscored/")
    reproduce.add_argument("--headline", default="results/headline.json")
    reproduce.add_argument("--write", action="store_true", help="write the file, do not compare")
    reproduce.set_defaults(func=cmd_reproduce)

    export = sub.add_parser(
        "export-web", help="write the JSON the static site in web/ is built from"
    )
    export.add_argument("--root", default=".", help="repository root (default: current directory)")
    export.add_argument(
        "--check",
        action="store_true",
        help="write nothing; exit 1 if the committed JSON differs from a fresh export",
    )
    export.set_defaults(func=cmd_export_web)
    add_run2(sub)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    logging.getLogger("httpx").setLevel(logging.WARNING)
    args = build_parser().parse_args(argv)
    if getattr(args, "repeats", 1) < 1:
        print("--repeats must be at least 1", file=sys.stderr)
        return EXIT_FAILED
    try:
        return args.func(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_FAILED


if __name__ == "__main__":
    raise SystemExit(main())
