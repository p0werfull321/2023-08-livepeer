# Attack Path Visualizer (MVP)

A lightweight, resume-friendly security project that turns a static cloud asset graph into:

1. Human-readable attack paths
2. Mermaid diagram output for quick visualization

## Why this is useful

This models security-architect thinking using explicit attack rules and graph traversal.

Example path:

`public EC2 -> SSRF -> IAM role -> S3 exfiltration`

## Inputs

- `sample_assets.json`: static cloud asset graph (`EC2`, `IAMRole`, `S3`)
- `attack_rules.yaml`: YAML attack transition rules

## Output

- Terminal attack-path summary
- `attack_paths.mmd` Mermaid graph file

## Run

```bash
python3 security/attack_path_visualizer/visualizer.py \
  --assets security/attack_path_visualizer/sample_assets.json \
  --rules security/attack_path_visualizer/attack_rules.yaml \
  --out security/attack_path_visualizer/attack_paths.mmd
```

Then paste `attack_paths.mmd` into any Mermaid renderer.

## Rule format

Each rule is a YAML list item with these fields:

- `id`: unique rule identifier
- `name`: human-readable description
- `from_type` / `to_type`: required source + destination node types
- `edge_relation` (optional): relation label required on matching edge
- `from_conditions` / `to_conditions` (optional): exact-match attribute filters
- `step`: attack-step text inserted into path narrative

## Notes

- No cloud API usage in MVP (intentionally static input)
- Rule engine is YAML-based with a built-in minimal parser (no external deps)
- Designed to be extended with new assets/rules
