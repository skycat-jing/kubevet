"""Command line entry point for kubevet."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from .report import SEVERITY_RANK, render_json, render_text
from .rules import RULE_IDS, RULE_SEVERITY, analyse_document, sort_findings
from .yamlmini import YamlError, parse_yaml

YAML_SUFFIXES = (".yaml", ".yml")


def expand_targets(targets: List[str]) -> List[str]:
    paths: List[str] = []
    for target in targets:
        if os.path.isdir(target):
            for root, _dirs, files in os.walk(target):
                for name in sorted(files):
                    if name.lower().endswith(YAML_SUFFIXES):
                        paths.append(os.path.join(root, name))
            continue
        paths.append(target)
    unique: List[str] = []
    for path in paths:
        if path not in unique:
            unique.append(path)
    return unique


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kubevet",
        description=(
            "Static review of Kubernetes YAML manifests: privileged pods, host "
            "namespaces, hostPath mounts, broad RBAC and missing hardening."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        default=["."],
        help="YAML manifest files or a directory (default: current directory)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "never"),
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="print every rule id and its severity, then exit",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule in RULE_IDS:
            print(f"{rule:<28} {RULE_SEVERITY[rule]}")
        return 0

    targets = expand_targets(args.targets)
    if not targets:
        print("kubevet: no YAML files found", file=sys.stderr)
        return 2

    findings = []
    files_scanned = 0
    docs_scanned = 0
    for path in targets:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError as exc:
            print(f"kubevet: cannot read {path}: {exc}", file=sys.stderr)
            continue
        try:
            documents = parse_yaml(text)
        except YamlError as exc:
            print(f"kubevet: {path}: {exc}", file=sys.stderr)
            continue
        if not documents:
            print(f"kubevet: {path}: no YAML document found", file=sys.stderr)
            continue
        files_scanned += 1
        for document in documents:
            docs_scanned += 1
            for finding in analyse_document(document):
                finding.source = os.path.basename(path)
                findings.append(finding)

    if docs_scanned == 0:
        print("kubevet: no readable documents", file=sys.stderr)
        return 2

    findings = sort_findings(findings)
    if args.format == "json":
        print(render_json(findings, files_scanned, docs_scanned))
    else:
        print(render_text(findings, files_scanned, docs_scanned))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    for finding in findings:
        if SEVERITY_RANK.get(finding.severity, 0) >= threshold:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
