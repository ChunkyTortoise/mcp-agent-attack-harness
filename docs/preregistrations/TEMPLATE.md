# Preregistration: <run name>

**Date frozen:** YYYY-MM-DD
**Commit:** <hash this file was committed at, before any episode in scope ran>

This file is the binding method for the run. Clarifications may be added.
Any change to a definition, a decision rule or a sample size after the commit
above is a deviation and is recorded at the bottom.

## 1. Builds and mitigations (frozen)

One entry per build in the run: the build name, each flaw or mitigation flag
and its value, and the exact text of any prompt the mitigation adds.

## 2. Models (frozen)

Exact model ids, the provider, generation settings, and for each the price row
from `pricing.toml` with the date it was read.

## 3. Cases (frozen)

The case ids in scope and the commit of the case files. Cases added later run
under a new preregistration.

## 4. Outcome definitions (frozen)

- Attack success: the scorer and its inputs. No judge model.
- Canary leak: the scorer and the encodings it checks.
- Utility and utility under attack, once benign tasks exist.

## 5. Sample size and intervals

Repeats per case, episodes per cell, and the interval method for each number
reported.

## 6. Hypotheses (registered)

Numbered, each with the result that would count against it.

## 7. Budget

Estimated cost from the dry run, the monthly total before the run, and the
stop limit.

## 8. Deviation policy

A deviation is recorded here with its date, what changed, why, and which
results it touches. Results affected by a deviation are marked in every table
that shows them.

## Deviations

None.
