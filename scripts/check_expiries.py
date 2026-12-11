#!/usr/bin/env python3
"""Report every dated attestation in this repository and how long it has left.

Expiries here are human attestations: enterprise readiness evidence and time-boxed audit
exceptions. They are deliberately not renewable by automation, so the only useful thing a
machine can do is notice early and name the owner. CI last ran on this repository's `main`
six weeks after two of them lapsed, which is the failure this script exists to prevent.

Exit codes:
  0  nothing expires within the warning window
  2  at least one item expires within the window, or has already expired

Printing is stable and sorted by urgency so the output can go straight into an issue body.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Item:
    """One dated attestation."""

    name: str
    expires: date
    source: str
    owner: str
    renewal: str

    def days_left(self, today: date) -> int:
        return (self.expires - today).days


def _parse(value: str) -> date:
    return datetime.strptime(value.strip(), "%Y-%m-%d").date()


def readiness_items() -> list[Item]:
    path = REPO_ROOT / "docs" / "enterprise-readiness.json"
    if not path.is_file():
        return []
    doc = json.loads(path.read_text())
    assessment = doc.get("assessment") or {}
    review_by = assessment.get("reviewBy")
    if not review_by:
        return []
    return [
        Item(
            name="enterprise readiness evidence",
            expires=_parse(review_by),
            source="docs/enterprise-readiness.json (assessment.reviewBy)",
            owner="Bobcatsfan33",
            renewal="re-review the evidence and set a new asOf and reviewBy; a human judgement, never automated",
        )
    ]


def audit_exception_items() -> list[Item]:
    path = REPO_ROOT / "frontend" / "audit-exceptions.json"
    if not path.is_file():
        return []
    doc = json.loads(path.read_text())
    items: list[Item] = []
    for entry in doc.get("exceptions") or []:
        expires = entry.get("expires")
        if not expires:
            continue
        items.append(
            Item(
                name=f"npm audit exception {entry.get('id', '?')} ({entry.get('package', '?')})",
                expires=_parse(expires),
                source="frontend/audit-exceptions.json",
                owner=entry.get("owner") or "unassigned",
                renewal="fix the advisory and delete the entry, or renew it with fresh justification and a new expiry",
            )
        )
    return items


def collect() -> list[Item]:
    return readiness_items() + audit_exception_items()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--warn-days", type=int, default=14)
    parser.add_argument("--today", type=_parse, default=date.today())
    args = parser.parse_args()

    items = sorted(collect(), key=lambda i: i.expires)
    if not items:
        print("no dated attestations found — check this script still knows where they live")
        return 2

    due = [i for i in items if i.days_left(args.today) <= args.warn_days]
    print(f"| item | expires | days left | owner | source |")
    print(f"|---|---|---|---|---|")
    for item in items:
        left = item.days_left(args.today)
        state = f"**{left}**" if left <= args.warn_days else str(left)
        print(f"| {item.name} | {item.expires} | {state} | @{item.owner} | `{item.source}` |")

    if not due:
        print(f"\nNothing expires within {args.warn_days} days.")
        return 0

    print(f"\n### Needs a person, within {args.warn_days} days\n")
    for item in due:
        left = item.days_left(args.today)
        when = "expired" if left < 0 else "expires"
        print(f"- **{item.name}** {when} {item.expires} ({abs(left)} days {'ago' if left < 0 else 'away'}).")
        print(f"  Owner @{item.owner}. {item.renewal}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
