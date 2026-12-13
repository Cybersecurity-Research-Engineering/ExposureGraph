from __future__ import annotations
import argparse, json, sys
from pathlib import Path

MAX_BYTES = 10_000_000
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}

def load(path):
    raw = Path(path).read_bytes()
    if len(raw) > MAX_BYTES:
        raise ValueError(f"{path}: exceeds 10 MB")
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result
    value = json.loads(
        raw.decode("utf-8", "strict"),
        object_pairs_hook=pairs,
        parse_constant=lambda token: (_ for _ in ()).throw(ValueError(f"invalid number: {token}")),
    )
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected object")
    return value

def correlate(inventory, findings):
    assets, items = inventory.get("assets"), findings.get("findings")
    if not isinstance(assets, list) or not isinstance(items, list):
        raise ValueError("assets and findings must be arrays")
    by_id = {}
    for index, asset in enumerate(assets):
        if not isinstance(asset, dict) or not isinstance(asset.get("asset_id"), str) or not asset["asset_id"]:
            raise ValueError(f"assets[{index}] requires asset_id")
        if asset["asset_id"] in by_id:
            raise ValueError(f"duplicate asset_id: {asset['asset_id']}")
        by_id[asset["asset_id"]] = asset
    nodes = [{"id": key, "kind": "asset", "label": str(value.get("name", key))}
             for key, value in sorted(by_id.items())]
    edges = []
    used_node_ids = set(by_id)
    orphan_findings = 0
    for index, finding in enumerate(items):
        if not isinstance(finding, dict) or not isinstance(finding.get("asset_id"), str):
            raise ValueError(f"findings[{index}] requires asset_id")
        severity = finding.get("severity", "unknown")
        if not isinstance(severity, str) or severity not in SEVERITY_RANK:
            raise ValueError(f"findings[{index}] has invalid severity")
        finding_id = finding.get("finding_id", f"finding:{index}")
        if not isinstance(finding_id, str) or not finding_id:
            raise ValueError(f"findings[{index}].finding_id must be non-empty text")
        if finding_id in used_node_ids:
            raise ValueError(f"duplicate or colliding graph node id: {finding_id}")
        used_node_ids.add(finding_id)
        title = finding.get("title", finding_id)
        evidence_ref = finding.get("evidence_ref")
        if not isinstance(title, str) or not isinstance(evidence_ref, (str, type(None))):
            raise ValueError(f"findings[{index}] title/evidence_ref have invalid types")
        if finding["asset_id"] not in by_id:
            orphan_findings += 1
            continue
        nodes.append({"id": finding_id, "kind": "finding", "label": title, "severity": severity})
        edges.append({
            "from": finding["asset_id"],
            "to": finding_id,
            "relation": "has_finding",
            "evidence_ref": evidence_ref,
        })
    nodes.sort(key=lambda item: (item["kind"], item["id"]))
    edges.sort(key=lambda item: (item["from"], item["to"], item["relation"]))
    highest = max(
        (SEVERITY_RANK[node["severity"]] for node in nodes if node["kind"] == "finding"),
        default=0,
    )
    return {
        "schema_version": "1.0",
        "mode": "offline_explicit_links_only",
        "network_activity": False,
        "nodes": nodes,
        "edges": edges,
        "summary": {
            "assets": len(by_id),
            "findings_linked": len(edges),
            "orphan_findings": orphan_findings,
            "highest_severity_rank": highest,
        },
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--findings", required=True)
    parser.add_argument("--out")
    args = parser.parse_args()
    try:
        output = json.dumps(correlate(load(args.inventory), load(args.findings)), indent=2, sort_keys=True) + "\n"
        if args.out:
            Path(args.out).write_text(output, encoding="utf-8")
        else:
            print(output, end="")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"exposure-graph: refused: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
