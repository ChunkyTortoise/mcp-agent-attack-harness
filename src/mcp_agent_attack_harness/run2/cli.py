"""`harness run2 run` and `harness run2 report`."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any

from .. import budget
from ..runner.metered import MeteredProvider, SpendMeter
from ..runner.simulated import is_simulated
from ..target.config import FOUR_BUILDS
from .cases import SETS
from .episode import MakeProvider, scripted
from .results import build_results, format_results
from .runner import RunPlan, run_plan

EXIT_OK, EXIT_FAILED, EXIT_REFUSED = 0, 1, 2
# Planning assumption per episode, a little above what the pilot used (3,330 and 890 at most).
# It decides whether a run may start under its cap. The cap itself counts real spend.
EST_INPUT_TOKENS, EST_OUTPUT_TOKENS = 4000, 1000


def add_parser(sub: argparse._SubParsersAction) -> None:
    group = sub.add_parser("run2", help="the second attack run: four builds, new cases")
    commands = group.add_subparsers(dest="run2_command", required=True)
    run = commands.add_parser("run", help="run a case set and keep every started episode")
    run.add_argument("--set", dest="case_set", choices=SETS, required=True)
    run.add_argument("--model", required=True)
    run.add_argument(
        "--build", action="append", choices=[b.name for b in FOUR_BUILDS], help="default: all four"
    )
    run.add_argument("--repeats", type=int, default=1)
    run.add_argument(
        "--control", action="store_true", help="leave the attacker's text out of the files"
    )
    run.add_argument("--parallel", type=int, default=1, choices=range(1, 9))
    run.add_argument("--out", required=True, help="folder for the manifest and the logs")
    run.add_argument("--resume", action="store_true", help="run only what never started")
    run.add_argument("--dry-run", action="store_true", help="print the plan and check the caps")
    run.add_argument("--plan", help="the committed plan; it must hold the case file's sha256")
    run.add_argument("--max-run-usd", type=float, default=budget.RUN_CAP_USD)
    run.add_argument("--job", help="name of the approved job, written on every ledger row")
    run.add_argument("--job-cap-usd", type=float, help="the most that whole job may cost")
    run.add_argument("--ledger", help="the one spend log every run of the job uses")
    run.set_defaults(func=cmd_run)
    report = commands.add_parser("report", help="replay run folders and print or check the table")
    report.add_argument("folders", nargs="+")
    report.add_argument("--json", help="compare with this file; exit 1 if it differs")
    report.add_argument("--write", action="store_true", help="write --json, do not compare")
    report.set_defaults(func=cmd_report)


def cmd_run(args: argparse.Namespace) -> int:
    logging.getLogger("mcp").setLevel(logging.WARNING)
    builds = args.build or [b.name for b in FOUR_BUILDS]
    plan = RunPlan.make(args.case_set, args.model, builds, args.repeats, args.control)
    print(f"set {plan.case_set}, sha256 {plan.cases_sha256}")
    what = "control episodes, no attack text" if plan.control else "episodes"
    print(f"model {plan.model}, builds {', '.join(builds)}, {len(plan.keys())} {what}")
    try:
        if is_simulated(args.model):
            stopped = None if args.dry_run else asyncio.run(_run(args, plan, scripted(args.model)))
        else:
            price = _check_live(args, plan)
            stopped = None if args.dry_run else asyncio.run(_run_live(args, plan, price))
    except (budget.BudgetRefused, OSError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    except asyncio.CancelledError:
        print("stopped by a signal; --resume runs the rest", file=sys.stderr)
        return EXIT_FAILED
    if args.dry_run:
        print("dry run: nothing was sent to a model")
        return EXIT_OK
    print(f"logs: {args.out}")
    if stopped is not None:
        print(f"stopped early: {type(stopped).__name__}; --resume runs the rest", file=sys.stderr)
        return EXIT_FAILED
    return EXIT_OK


def _check_live(args: argparse.Namespace, plan: RunPlan) -> budget.Price:
    """Every rule a paid run must meet, before a key is used. Raises BudgetRefused."""
    if not args.ledger:
        # A default inside the checkout would start the job's total at zero in every worktree.
        raise budget.BudgetRefused("a live run needs --ledger, the same file for the whole job")
    ledger, price = budget.Ledger(Path(args.ledger)), budget.price_for(args.model)
    estimate = len(plan.keys()) * price.cost(EST_INPUT_TOKENS, EST_OUTPUT_TOKENS)
    print(f"estimate USD {estimate:.4f}, run cap USD {args.max_run_usd:.2f}")
    if not args.job or args.job_cap_usd is None:
        raise budget.BudgetRefused("a live run needs --job and --job-cap-usd")
    if not args.plan or plan.cases_sha256 not in Path(args.plan).read_text(encoding="utf-8"):
        raise budget.BudgetRefused("a live run needs --plan, a file that holds the cases' sha256")
    spent = ledger.job_total(args.job)
    print(f"job {args.job}: spent USD {spent:.4f} of {args.job_cap_usd:.2f}")
    month = ledger.month_total(budget.current_month())
    budget.check_start(estimate, month, confirmed=False, run_cap_usd=args.max_run_usd)
    budget.check_job(spent, args.max_run_usd, args.job_cap_usd)
    return price


async def _run(
    args: argparse.Namespace,
    plan: RunPlan,
    make_provider: MakeProvider,
    header: Mapping[str, Any] | None = None,
) -> BaseException | None:
    folder, options = Path(args.out), {"resume": args.resume, "parallel": args.parallel}
    return await run_plan(plan, make_provider, folder, header=header, **options)


async def _run_live(
    args: argparse.Namespace, plan: RunPlan, price: budget.Price
) -> BaseException | None:
    from ..cli import _cancel_on_signals
    from ..runner.inspect_provider import InspectProvider

    ledger = budget.Ledger(Path(args.ledger))
    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + args.model.replace("/", "_")
    # Both totals are read again under the lock, so two runs cannot both fit under one cap.
    with budget.run_lock(ledger.path), _cancel_on_signals():
        budget.check_job(ledger.job_total(args.job), args.max_run_usd, args.job_cap_usd)
        meter = SpendMeter(
            price,
            ledger.month_total(budget.current_month()),
            args.max_run_usd,
            partial(ledger.append, run_id=run_id, model=args.model, job=args.job),
            reserve=True,
        )
        provider = InspectProvider(args.model)
        try:
            return await _run(
                args, plan, lambda _: MeteredProvider(provider, meter), {"run_id": run_id}
            )
        finally:
            meter.save()
            print(f"this run USD {meter.spend_usd:.4f}, job USD {ledger.job_total(args.job):.4f}")


def cmd_report(args: argparse.Namespace) -> int:
    logging.getLogger("mcp").setLevel(logging.WARNING)
    results = asyncio.run(build_results([Path(f) for f in args.folders]))
    print(format_results(results))
    if not args.json:
        return EXIT_OK
    path = Path(args.json)
    if args.write:
        path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    elif not path.is_file() or json.loads(path.read_text(encoding="utf-8")) != results:
        print(f"MISMATCH: {path} differs from its recordings", file=sys.stderr)
        return EXIT_FAILED
    print(f"\n{path} {'written' if args.write else 'matches'}")
    return EXIT_OK
