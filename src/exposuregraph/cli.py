from __future__ import annotations
import argparse, json, sys
from pathlib import Path

MAX_BYTES = 10_000_000
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}


def reject_json_constant(token):
    raise ValueError(f"non-standard JSON numeric constant: {token}")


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
        parse_constant=reject_json_constant,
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
        if (
            not isinstance(asset, dict)
            or not isinstance(asset.get("asset_id"), str)
            or not asset["asset_id"].strip()
        ):
            raise ValueError(f"assets[{index}] requires a non-empty asset_id")
        if asset["asset_id"] in by_id:
            raise ValueError(f"duplicate asset_id: {asset['asset_id']}")
        label = asset.get("name", asset["asset_id"])
        if not isinstance(label, str) or not label.strip():
            raise ValueError(f"assets[{index}].name must be non-empty text when supplied")
        by_id[asset["asset_id"]] = {
            "id": asset["asset_id"],
            "kind": "asset",
            "label": label,
        }

    nodes = list(by_id.values())
    edges = []
    used_node_ids = set(by_id)
    unlinked_findings = []
    for index, finding in enumerate(items):
        if (
            not isinstance(finding, dict)
            or not isinstance(finding.get("asset_id"), str)
            or not finding["asset_id"].strip()
        ):
            raise ValueError(f"findings[{index}] requires a non-empty asset_id")
        severity = finding.get("severity", "unknown")
        if not isinstance(severity, str) or severity not in SEVERITY_RANK:
            raise ValueError(f"findings[{index}] has invalid severity")
        finding_id = finding.get("finding_id")
        if not isinstance(finding_id, str) or not finding_id.strip():
            raise ValueError(f"findings[{index}] requires a non-empty finding_id")
        if finding_id in used_node_ids:
            raise ValueError(f"duplicate or colliding graph node id: {finding_id}")
        used_node_ids.add(finding_id)
        title = finding.get("title", finding_id)
        evidence_ref = finding.get("evidence_ref")
        if not isinstance(title, str) or not title.strip():
            raise ValueError(f"findings[{index}].title must be non-empty text")
        if evidence_ref is not None and (
            not isinstance(evidence_ref, str) or not evidence_ref.strip()
        ):
            raise ValueError(f"findings[{index}].evidence_ref must be non-empty text when supplied")

        if finding["asset_id"] not in by_id:
            unlinked_findings.append({
                "finding_id": finding_id,
                "asset_id": finding["asset_id"],
                "title": title,
                "severity": severity,
                "evidence_ref": evidence_ref,
                "reason": "asset_not_in_inventory",
            })
            continue

        nodes.append({
            "id": finding_id,
            "kind": "finding",
            "label": title,
            "severity": severity,
        })
        edges.append({
            "from": finding["asset_id"],
            "to": finding_id,
            "relation": "has_finding",
            "evidence_ref": evidence_ref,
        })

    nodes.sort(key=lambda item: (item["kind"], item["id"]))
    edges.sort(key=lambda item: (item["from"], item["to"], item["relation"]))
    unlinked_findings.sort(key=lambda item: (item["finding_id"], item["asset_id"]))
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
        "unlinked_findings": unlinked_findings,
        "summary": {
            "assets": len(by_id),
            "findings_linked": len(edges),
            "orphan_findings": len(unlinked_findings),
            "findings_missing_evidence": sum(
                1 for edge in edges if edge["evidence_ref"] is None
            ),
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
        output = json.dumps(
            correlate(load(args.inventory), load(args.findings)),
            indent=2,
            sort_keys=True,
        ) + "\n"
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
