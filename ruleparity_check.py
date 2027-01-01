#!/usr/bin/env python3
"""Independent checker for RuleParity proof files (formats ruleparity/1
and ruleparity/2).

It shares no code with the engine that made the proof and needs only the Python
standard library. It re-reads both rule lists and replays the proof tree:

  * "D:V" cuts the current box at value V of dimension D. Values below V go to
    the next subtree, the rest to the one after. So the leaves cover every
    packet exactly once, whatever the engine did.
  * "7:C" splits on condition C, for example "the schedule is active". The next
    subtree is the case where it does not hold, the one after where it does.
  * "=" claims that both policies treat every packet in the box the same.
  * "!" claims that they treat every packet in the box differently.

Each claim is checked from the rules alone. A wrong or edited proof is rejected.

What it does not check: that the rule lists were read correctly from the
original configuration files. Use --before and --after to confirm that the
proof belongs to the files you hold.

Exit codes: 0 valid and no differences, 1 valid with differences, 2 rejected.
"""

import argparse
import hashlib
import json
import sys

MAX = (2**32 - 1, 2**32 - 1, 255, 65535, 65535)  # src, dst, proto, sport, dport


class Rejected(Exception):
    pass


def need(ok, why):
    if not ok:
        raise Rejected(why)


def load_sets(raw, top, where):
    need(isinstance(raw, list) and raw, f"{where}: empty set")
    out, last = [], -1
    for pair in raw:
        need(isinstance(pair, list) and len(pair) == 2, f"{where}: bad interval")
        lo, hi = pair
        need(type(lo) is int and type(hi) is int, f"{where}: not a whole number")
        need(last < lo <= hi <= top, f"{where}: interval out of order or range")
        out.append((lo, hi))
        last = hi
    return tuple(out)


def load_rules(side, zones, conditions):
    rules = []
    for i, r in enumerate(side["rules"]):
        where = f"rule {i}"
        need(type(r["permit"]) is bool, f"{where}: bad action")
        sets = (
            load_sets(r["src"], MAX[0], where),
            load_sets(r["dst"], MAX[1], where),
            load_sets(r["src_zone"], zones - 1, where),
            load_sets(r["dst_zone"], zones - 1, where),
        )
        services = []
        need(r["service"], f"{where}: no service")
        for s in r["service"]:
            need(len(s) == 6 and all(type(v) is int for v in s), f"{where}: bad service")
            box = ((s[0], s[1]), (s[2], s[3]), (s[4], s[5]))
            for (lo, hi), top in zip(box, MAX[2:]):
                need(0 <= lo <= hi <= top, f"{where}: service out of range")
            services.append(box)
        conds = r.get("if", [])
        need(isinstance(conds, list) and all(type(c) is int and 0 <= c < conditions for c in conds), f"{where}: bad condition")
        rules.append((r["permit"], sets, tuple(services), frozenset(conds)))
    return rules


# A box is a tuple of seven intervals in the order of the proof format:
# src, dst, proto, sport, dport, source zone, destination zone.
SET_DIMS = (0, 1, 5, 6)


def clip_set(s, lo, hi):
    if s[0][0] >= lo and s[-1][1] <= hi:
        return s
    return tuple((max(a, lo), min(b, hi)) for a, b in s if a <= hi and b >= lo)


def clip(rules, box):
    """Restrict an ordered rule list to a box, up to the first full match."""
    out = []
    ports = box[2:5]
    for permit, sets, services, conds in rules:
        new = []
        for s, d in zip(sets, SET_DIMS):
            c = clip_set(s, *box[d])
            if not c:
                break
            new.append(c)
        else:
            keep = []
            for sv in services:
                c = tuple((max(a, lo), min(b, hi)) for (a, b), (lo, hi) in zip(sv, ports))
                if all(a <= b for a, b in c):
                    keep.append(c)
            if keep:
                rule = (permit, tuple(new), tuple(keep), conds)
                out.append(rule)
                if not conds and all(s == (box[d],) for s, d in zip(rule[1], SET_DIMS)) and ports in rule[2]:
                    return out, True
    return out, False


def set_inside(a, b):
    return all(any(lo >= x and hi <= y for x, y in b) for lo, hi in a)


def service_inside(s, many):
    return any(all(a >= x and b <= y for (a, b), (x, y) in zip(s, o)) for o in many)


def inside(r, o):
    """True only if every packet matched by r is matched by o."""
    return o[3] <= r[3] and all(set_inside(a, b) for a, b in zip(r[1], o[1])) and all(service_inside(s, o[2]) for s in r[2])


def settle(rules, cond, holds):
    """Fix one condition: rules that need it are freed of it or dropped."""
    return [(r[0], r[1], r[2], r[3] - {cond}) for r in rules if holds or cond not in r[3]]


def leading_run(rules):
    n = 1
    while n < len(rules) and rules[n][0] == rules[0][0]:
        n += 1
    return n


def same_action(rules):
    return len({r[0] for r in rules}) == 1


def settled(run, other):
    """Rules of a run whose packets are all matched by one rule of the other."""
    exact = set(other)
    return [r in exact or any(inside(r, o) for o in other) for r in run]


def equal_claim_holds(a, b):
    """Both lists end in a rule that matches the whole box.

    Take the leading same-action run on each side, with equal actions. A packet
    matched by both runs gets that action from both policies, so a rule inside
    a rule of the other run is settled and can be removed. Packets it does not
    match are unaffected. Repeat, then compare what is left.
    """
    while a and b and a[0][0] == b[0][0]:
        na, nb = leading_run(a), leading_run(b)
        ga, gb = settled(a[:na], b[:nb]), settled(b[:nb], a[:na])
        if not any(ga) and not any(gb):
            break
        a = [r for r, gone in zip(a, ga) if not gone] + a[na:]
        b = [r for r, gone in zip(b, gb) if not gone] + b[nb:]
    if not a or not b:
        return True  # the full-match rule was settled, so the whole box is
    return same_action(a) and same_action(b) and a[0][0] == b[0][0]


def check(proof):
    need(proof.get("format") in ("ruleparity/1", "ruleparity/2"), "unknown proof format")
    named = proof["conditions"] if proof["format"] == "ruleparity/2" else []
    need(isinstance(named, list) and len({c["sha256"] for c in named}) == len(named), "bad list of conditions")
    zones = proof["zones"]
    need(type(zones) is int and zones >= 1, "bad zone count")
    before, after = load_rules(proof["before"], zones, len(named)), load_rules(proof["after"], zones, len(named))
    z = (0, zones - 1)
    stack = [(tuple((0, m) for m in MAX) + (z, z), before, after, frozenset())]
    regions = steps = 0
    for step in proof["tree"].split(" "):
        need(stack, "steps left over after the last box")
        box, ra, rb, fixed = stack.pop()
        steps += 1
        a, full_a = clip(ra, box)
        b, full_b = clip(rb, box)
        if step in ("=", "!"):
            need(full_a and full_b, f"step {steps}: no rule covers the whole box")
            if step == "=":
                need(equal_claim_holds(a, b), f"step {steps}: the claim of equal treatment does not hold")
            else:
                need(same_action(a) and same_action(b) and a[0][0] != b[0][0],
                     f"step {steps}: the claim of different treatment does not hold")
                regions += 1
            continue
        d, v = (int(x) for x in step.split(":"))
        if d == 7:
            need(0 <= v < len(named) and v not in fixed, f"step {steps}: bad condition")
            for holds in (True, False):
                stack.append((box, settle(a, v, holds), settle(b, v, holds), fixed | {v}))
            continue
        need(0 <= d < 7, f"step {steps}: bad dimension")
        lo, hi = box[d]
        need(lo < v <= hi, f"step {steps}: cut is outside the box")
        stack.append((box[:d] + ((v, hi),) + box[d + 1:], a, b, fixed))
        stack.append((box[:d] + ((lo, v - 1),) + box[d + 1:], a, b, fixed))
    need(not stack, "the proof ends before every box is settled")
    return steps, regions


def main():
    p = argparse.ArgumentParser(description="Check a RuleParity proof file.")
    p.add_argument("proof")
    p.add_argument("--before", help="original configuration before the change")
    p.add_argument("--after", help="original configuration after the change")
    args = p.parse_args()
    try:
        with open(args.proof, encoding="utf-8") as f:
            proof = json.load(f)
        steps, regions = check(proof)
        for side in ("before", "after"):
            path = getattr(args, side)
            if path:
                with open(path, "rb") as f:
                    digest = hashlib.sha256(f.read()).hexdigest()
                need(digest == proof[side]["sha256"], f"{path} is not the file this proof was made from")
        gaps = [g for s in ("before", "after") for g in proof[s]["gaps"] if g["level"] == "blocking"]
    except (Rejected, KeyError, TypeError, ValueError, IndexError, AttributeError, OSError) as e:
        print(f"REJECTED: {e}")
        return 2
    print(f"VALID: {steps} steps checked.")
    print(f"The rule lists differ in {regions} regions." if regions else "The rule lists treat every packet the same.")
    if proof.get("conditions"):
        print(f"{len(proof['conditions'])} conditions, such as schedules or user groups, are taken to mean the same wherever they are written the same.")
    if gaps:
        print(f"Warning: {len(gaps)} items in the original files could not be modelled, so this is not a full proof about the firewalls.")
    return 1 if regions else 0


if __name__ == "__main__":
    sys.exit(main())
