#!/usr/bin/env python3
"""Attack Path Visualizer MVP.

Static asset graph + YAML rules -> attack paths + Mermaid graph.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class Rule:
    id: str
    name: str
    from_type: str
    to_type: str
    step: str
    edge_relation: str | None = None
    from_conditions: dict[str, Any] | None = None
    to_conditions: dict[str, Any] | None = None


def parse_scalar(value: str) -> Any:
    value = value.strip()
    if value == "true":
        return True
    if value == "false":
        return False
    if value in {"null", "~"}:
        return None
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [parse_scalar(part.strip()) for part in inner.split(",")]
    if value.startswith(('"', "'")) and value.endswith(('"', "'")):
        return value[1:-1]
    if value.lstrip("-").isdigit():
        return int(value)
    return value


def parse_simple_yaml_rules(path: Path) -> list[dict[str, Any]]:
    """Parse a constrained YAML list-of-maps format used by this MVP.

    Supported features:
    - Top-level list items: `- key: value`
    - Nested map blocks (two-space indentation)
    - Scalars: strings, bool, int, null, inline lists
    """

    lines = path.read_text(encoding="utf-8").splitlines()
    items: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    current_nested_key: str | None = None

    for raw in lines:
        line = raw.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue

        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()

        if indent == 0 and stripped.startswith("- "):
            if current is not None:
                items.append(current)
            current = {}
            current_nested_key = None
            remainder = stripped[2:]
            if remainder:
                key, value = remainder.split(":", 1)
                current[key.strip()] = parse_scalar(value)
            continue

        if current is None:
            raise ValueError(f"Invalid YAML structure near line: {raw}")

        if indent == 2:
            key, value = stripped.split(":", 1)
            key = key.strip()
            value = value.strip()
            if value:
                current[key] = parse_scalar(value)
                current_nested_key = None
            else:
                current[key] = {}
                current_nested_key = key
            continue

        if indent == 4 and current_nested_key:
            key, value = stripped.split(":", 1)
            current[current_nested_key][key.strip()] = parse_scalar(value)
            continue

        raise ValueError(f"Unsupported YAML indentation or syntax near: {raw}")

    if current is not None:
        items.append(current)

    return items


def load_rules(path: Path) -> list[Rule]:
    raw_rules = parse_simple_yaml_rules(path)
    rules: list[Rule] = []
    for raw in raw_rules:
        rules.append(
            Rule(
                id=raw["id"],
                name=raw["name"],
                from_type=raw["from_type"],
                to_type=raw["to_type"],
                step=raw["step"],
                edge_relation=raw.get("edge_relation"),
                from_conditions=raw.get("from_conditions"),
                to_conditions=raw.get("to_conditions"),
            )
        )
    return rules


def matches_conditions(attributes: dict[str, Any], conditions: dict[str, Any] | None) -> bool:
    if not conditions:
        return True
    return all(attributes.get(key) == expected for key, expected in conditions.items())


def find_attack_paths(graph: dict[str, Any], rules: list[Rule], max_hops: int = 4) -> list[list[str]]:
    nodes = {node["id"]: node for node in graph["nodes"]}
    edges = graph["edges"]

    starts = [node for node in graph["nodes"] if node.get("attributes", {}).get("public") is True]
    paths: list[list[str]] = []

    def dfs(current_node: dict[str, Any], narrative: list[str], depth: int, visited: set[str]) -> None:
        if depth >= max_hops:
            return

        for edge in edges:
            if edge["from"] != current_node["id"]:
                continue

            target = nodes[edge["to"]]
            for rule in rules:
                if current_node["type"] != rule.from_type or target["type"] != rule.to_type:
                    continue
                if rule.edge_relation and edge.get("relation") != rule.edge_relation:
                    continue
                if not matches_conditions(current_node.get("attributes", {}), rule.from_conditions):
                    continue
                if not matches_conditions(target.get("attributes", {}), rule.to_conditions):
                    continue

                attack_step = (
                    f"{current_node['name']} ({current_node['type']}) -> "
                    f"[{rule.step}] -> {target['name']} ({target['type']})"
                )
                next_narrative = narrative + [attack_step]
                paths.append(next_narrative)

                if target["id"] not in visited:
                    dfs(target, next_narrative, depth + 1, visited | {target["id"]})

    for start in starts:
        root = [f"Entry: {start['name']} ({start['type']})"]
        dfs(start, root, 0, {start["id"]})

    return paths


def build_mermaid(paths: list[list[str]]) -> str:
    lines = ["graph LR"]
    seen_edges: set[tuple[str, str, str]] = set()

    for i, path in enumerate(paths, 1):
        prev = f"P{i}_0"
        lines.append(f"    {prev}[\"{path[0]}\"]")
        for j, step in enumerate(path[1:], 1):
            node_id = f"P{i}_{j}"
            lines.append(f"    {node_id}[\"{step}\"]")
            edge_key = (prev, node_id, "next")
            if edge_key not in seen_edges:
                lines.append(f"    {prev} --> {node_id}")
                seen_edges.add(edge_key)
            prev = node_id

    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Attack Path Visualizer MVP")
    parser.add_argument("--assets", required=True, type=Path, help="Path to asset graph JSON")
    parser.add_argument("--rules", required=True, type=Path, help="Path to YAML rule file")
    parser.add_argument("--out", required=True, type=Path, help="Output Mermaid file")
    args = parser.parse_args()

    graph = json.loads(args.assets.read_text(encoding="utf-8"))
    rules = load_rules(args.rules)
    paths = find_attack_paths(graph, rules)

    if not paths:
        print("No attack paths found.")
        return

    print("Detected attack paths:\n")
    for idx, path in enumerate(paths, 1):
        print(f"Path {idx}:")
        for step in path:
            print(f"  - {step}")
        print()

    mermaid = build_mermaid(paths)
    args.out.write_text(mermaid, encoding="utf-8")
    print(f"Mermaid graph written to {args.out}")


if __name__ == "__main__":
    main()
