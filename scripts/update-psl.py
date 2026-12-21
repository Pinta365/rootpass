#!/usr/bin/env python3
"""Refresh the Public Suffix List the core ships ([ITM-4]).

Usage: scripts/update-psl.py <public_suffix_list.dat> > crates/rootpass/data/public_suffix_list.dat

Download the list from https://publicsuffix.org/list/public_suffix_list.dat (and only from there), check the diff,
and commit it with the version line in the message. The output keeps the licence header, the version and commit lines
and every rule of both sections (ICANN and private); other comments are dropped. Rules with non-ASCII labels are
written in their ASCII form (`xn--` + Punycode of the lower-cased label), as hosts reach the clients in that form.
"""
import sys


def ascii_label(label: str) -> str:
    label = label.lower()
    if label.isascii():
        return label
    return "xn--" + label.encode("punycode").decode("ascii")


def ascii_rule(rule: str) -> str:
    prefix = "!" if rule.startswith("!") else ""
    body = rule[len(prefix):]
    return prefix + ".".join(l if l == "*" else ascii_label(l) for l in body.split("."))


def main() -> None:
    lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
    out = []
    for line in lines[:3]:  # the MPL-2.0 header
        out.append(line)
    out.append("// Rules from https://publicsuffix.org/list/public_suffix_list.dat, both sections, other comments")
    out.append("// dropped and non-ASCII labels in their xn-- form (scripts/update-psl.py).")
    for line in lines:
        if line.startswith("// VERSION:") or line.startswith("// COMMIT:"):
            out.append(line)
    rules = []
    for line in lines:
        rule = line.split()[0] if line.strip() else ""
        if not rule or rule.startswith("//"):
            continue
        rules.append(ascii_rule(rule))
    out.extend(rules)
    sys.stdout.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
