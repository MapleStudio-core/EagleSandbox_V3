#!/usr/bin/env python3
"""Generate EagleSandbox ATT&CK detection rules from catalog JSON.

Pure data pipeline: reads tools/attackdb_catalog/{techniques.json, signals.json}
and writes internal/attackdb/data/{attack_rules.json, technique_names.json}.

Rule generation mirrors the historical make_rule semantics:
  proc/cmd -> category=process, field=target
  reg      -> category=registry,  field=target
  file     -> category=file,      field=target
  net      -> category=network,   field=target
  wmi      -> category=wmi,       field=target
  svc      -> category=service,   field=target
  detail   -> category=process,   field=detail
  api      -> category="" with api=value (exact routine match)
  op       -> contains
  id       -> EAGLE-AT-%05d

A signal listed in low_confidence (dual-use, ubiquitous) downgrades severity by
one tier (critical->high->medium->low) so it never alone raises a high/critical
verdict. Severity baseline comes from techniques.json tuple index 2.

Usage:
  python3 tools/gen_attack_rules.py            # emit data files
  python3 tools/gen_attack_rules.py --count    # print total rule count
  python3 tools/gen_attack_rules.py --check    # validate all tids are registered
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CATALOG = os.path.join(HERE, "attackdb_catalog")
OUT_DIR = os.path.join(HERE, "..", "internal", "attackdb", "data")

CAT_OF_KIND = {
    "proc": "process",
    "cmd": "process",
    "api": "",
    "reg": "registry",
    "file": "file",
    "net": "network",
    "wmi": "wmi",
    "svc": "service",
    "detail": "process",
}

KIND_LABEL = {
    "proc": "process", "cmd": "command line", "api": "API", "reg": "registry",
    "file": "file", "net": "network", "wmi": "WMI", "svc": "service",
    "detail": "evidence",
}

SEV_ORDER = ["low", "medium", "high", "critical"]


def downgrade(sev):
    """Lower severity by one tier; floor at low."""
    idx = SEV_ORDER.index(sev) if sev in SEV_ORDER else 1
    return SEV_ORDER[max(0, idx - 1)]


def load_catalog():
    tech = json.load(open(os.path.join(CATALOG, "techniques.json")))
    sig = json.load(open(os.path.join(CATALOG, "signals.json")))
    return tech, sig


def collect_triples(tech, sig):
    """Yield (tid, kind, value) from forward signals and pools."""
    seen = set()
    signals = sig.get("signals", {})
    pools = sig.get("pools", {})

    for tid, kinds in signals.items():
        if tid not in tech:
            continue
        for kind, vals in kinds.items():
            if kind not in CAT_OF_KIND:
                continue
            for v in vals:
                key = (tid, kind, v.lower())
                if key not in seen:
                    seen.add(key)
                    yield (tid, kind, v)

    for kind, bucket in pools.items():
        if kind not in CAT_OF_KIND:
            continue
        for val, tids in bucket.items():
            for tid in tids:
                if tid not in tech:
                    continue
                key = (tid, kind, val.lower())
                if key not in seen:
                    seen.add(key)
                    yield (tid, kind, val)


def make_rule(idx, tid, tactic, name, sev, kind, value, lowset):
    sev_base = sev
    if value.lower() in lowset.get(kind, set()):
        sev = downgrade(sev)

    cat = CAT_OF_KIND[kind]
    rule_id = "EAGLE-AT-%05d" % idx
    label = KIND_LABEL[kind]
    rule_name = "%s (%s: %s)" % (name, label, value)
    desc = "Observed %s behavior '%s' is associated with %s (%s)." % (label, value, name, tid)
    if sev != sev_base:
        desc += " Dual-use signal: observation only, not a standalone high/critical verdict."

    match = {}
    if cat:
        match["category"] = cat
    if kind == "api":
        match["api"] = value
    else:
        match["field"] = "detail" if kind == "detail" else "target"
        match["op"] = "contains"
        match["value"] = value

    return {
        "id": rule_id,
        "name": rule_name,
        "tactic": tactic,
        "technique": tid,
        "severity": sev,
        "description": desc,
        "match": match,
    }


def main():
    tech, sig = load_catalog()
    low_raw = sig.get("low_confidence", {})
    lowset = {k: set(v.lower() for v in vs) for k, vs in low_raw.items()}

    rules = []
    names = {}
    idx = 1
    for tid, kind, value in collect_triples(tech, sig):
        tactic, name, sev = tech[tid]
        names[tid] = name
        rules.append(make_rule(idx, tid, tactic, name, sev, kind, value, lowset))
        idx += 1

    if "--check" in sys.argv:
        bad = sorted(t for t in tech if t not in names)
        if bad:
            print("unregistered tids missing signals:", bad)
            sys.exit(1)
        print("check OK: %d rules, %d techniques" % (len(rules), len(names)))
        return

    if "--count" in sys.argv:
        print(len(rules))
        return

    os.makedirs(OUT_DIR, exist_ok=True)
    with open(os.path.join(OUT_DIR, "attack_rules.json"), "w") as f:
        json.dump(rules, f, indent=1, ensure_ascii=False)
    with open(os.path.join(OUT_DIR, "technique_names.json"), "w") as f:
        json.dump(names, f, indent=1, ensure_ascii=False)
    sys.stderr.write("emitted %d ATT&CK rules across %d techniques\n" % (len(rules), len(names)))


if __name__ == "__main__":
    main()
