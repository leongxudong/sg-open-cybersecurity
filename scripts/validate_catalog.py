#!/usr/bin/env python3
"""Validate the initial catalogue's structural integrity (not compliance)."""
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def read(name):
    return json.loads((ROOT / "catalog" / f"{name}.json").read_text(encoding="utf-8"))

def validate():
    tools = read("tools")
    controls = read("controls")
    gaps = read("gaps")
    errors = []

    def check(condition, message):
        if not condition:
            errors.append(message)

    tool_ids = [t["id"] for t in tools]
    check(len(tool_ids) == len(set(tool_ids)), "Duplicate tool IDs")
    for t in tools:
        check(t["url"].startswith("https://"), f"{t['id']}: invalid upstream URL")
        check(bool(t["license"] and t["limits"] and t["license_review"]),
              f"{t['id']}: missing license caveat or limitations")
        check(t["status"] == "candidate", f"{t['id']}: unexpected initial status")

    definitions = {"Cyber Essentials": ("CE", "A", 9),
                   "Cyber Trust": ("CT", "B", 22)}
    keys = []
    for c in controls:
        if c["framework"] not in definitions:
            errors.append(f"Unknown framework: {c['framework']}")
            continue
        short, _, _ = definitions[c["framework"]]
        key = f"{short}:{c['id']}"
        keys.append(key)
        check(bool(c["tools"]) and set(c["tools"]) <= set(tool_ids),
              f"{key}: missing or unknown tools")
        check(c["fit"] in {"strong", "partial", "manual"}, f"{key}: invalid fit")
        check(c["status"] == "mapped-only", f"{key}: unexpected initial status")
        check(bool(c["evidence"] and c["limitations"] and c["reference"]),
              f"{key}: missing evidence, reference or limitation")
    check(len(keys) == len(set(keys)), "Duplicate framework references")
    expected = {f"{short}:{prefix}.{i}"
                for short, prefix, count in definitions.values()
                for i in range(1, count + 1)}
    check(set(keys) == expected, "Missing/unexpected framework areas")

    tiers = ["Supporter", "Practitioner", "Promoter", "Performer", "Advocate"]
    tier_counts = Counter(c.get("first_classical_tier") for c in controls
                          if c["framework"] == "Cyber Trust")
    check(set(tier_counts) == set(tiers), "Unexpected Cyber Trust tier labels")
    cumulative = [sum(tier_counts[t] for t in tiers[:i+1]) for i in range(len(tiers))]
    check(cumulative == [10, 13, 19, 21, 22], "Classical tier totals differ")

    gap_ids = [g["id"] for g in gaps]
    check(set(gap_ids) == {f"G{i:02d}" for i in range(1, 7)}
          and len(gap_ids) == 6, "Missing/duplicate deferred gaps")
    for g in gaps:
        check(bool(g["controls"]) and set(g["controls"]) <= set(keys),
              f"{g['id']}: unknown control reference")
        check(bool(g["interim"] and g["exit"]), f"{g['id']}: missing mitigation/exit")
        check(g["status"] == "deferred", f"{g['id']}: unexpected initial status")

    for c in controls:
        filename = ("cyber-essentials.md" if c["framework"] == "Cyber Essentials"
                    else "cyber-trust.md")
        doc = (ROOT / "docs" / filename).read_text(encoding="utf-8")
        check(f"| {c['id']} | {c['domain']} |" in doc, f"{c['id']}: missing docs row")
    for t in tools:
        doc = (ROOT / "docs" / "tool-catalogue.md").read_text(encoding="utf-8")
        check(f"[{t['name']}]({t['url']})" in doc, f"{t['id']}: missing docs row")
    for g in gaps:
        doc = (ROOT / "docs" / "gap-register.md").read_text(encoding="utf-8")
        check(f"| {g['id']} | {g['name']} |" in doc, f"{g['id']}: missing docs row")

    if errors:
        raise SystemExit("\n".join(errors))
    print(f"PASS: {len(controls)} mapping areas, {len(tools)} tool candidates, "
          f"{len(gaps)} deferred gaps; classical tiers {cumulative}.")
    print("Structural validation only; no control compliance or tool validation inferred.")

if __name__ == "__main__":
    validate()
