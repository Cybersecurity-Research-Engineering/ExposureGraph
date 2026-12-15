from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any

MAX_BYTES = 10_000_000
MAX_NODES = 50_000
MAX_EDGES = 200_000
MAX_EVIDENCE = 100_000
MAX_PATH_DEPTH = 12
MAX_PATHS = 500
MAX_PATH_EXPANSIONS = 100_000
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
EVIDENCE_HASH_RE = re.compile(r"^[0-9a-fA-F]{64}$")

IDENTITY_TYPES = {
    "human",
    "service_account",
    "service_principal",
    "managed_identity",
    "workload_identity",
    "machine_identity",
    "role",
    "group",
}
NETWORK_TYPES = {"domain", "ip", "cidr", "service", "endpoint"}

RELATION_ENDPOINTS = {
    "resolves_to": ({"asset", "network_entity"}, {"network_entity"}),
    "connects_to": ({"asset", "identity", "cloud_resource"}, {"network_entity", "cloud_resource"}),
    "assumes_role": ({"identity"}, {"identity"}),
    "member_of": ({"identity"}, {"identity"}),
    "trusts": ({"identity", "cloud_resource"}, {"identity", "cloud_resource"}),
    "has_permission": ({"identity"}, {"cloud_resource"}),
    "attached_to": ({"identity", "cloud_resource"}, {"cloud_resource"}),
    "runs": ({"cloud_resource", "asset"}, {"network_entity"}),
    "exposes": ({"asset", "cloud_resource", "network_entity"}, {"network_entity", "cloud_resource"}),
    "accesses": ({"identity"}, {"cloud_resource", "network_entity"}),
    "depends_on": ({"asset", "cloud_resource"}, {"cloud_resource", "network_entity"}),
    "has_finding": ({"asset", "identity", "network_entity", "cloud_resource"}, {"finding"}),
    "routes_to": ({"network_entity"}, {"network_entity"}),
    "uses_identity": ({"asset", "cloud_resource"}, {"identity"}),
}


def reject_json_constant(token: str) -> None:
    raise ValueError(f"non-standard JSON numeric constant: {token}")


def load(path: str | Path) -> dict[str, Any]:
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


def _nonempty_text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be non-empty text")
    return value.strip()


def _timestamp(value: Any, field: str) -> str:
    text = _nonempty_text(value, field)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} must be ISO 8601") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field} must include a timezone offset")
    return parsed.isoformat()


def _normalise_evidence(records: Any) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    if not isinstance(records, list):
        raise ValueError("evidence must be an array")
    if len(records) > MAX_EVIDENCE:
        raise ValueError(f"evidence exceeds {MAX_EVIDENCE} records")

    by_id: dict[str, dict[str, Any]] = {}
    output: list[dict[str, Any]] = []
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(f"evidence[{index}] must be an object")
        evidence_id = _nonempty_text(record.get("evidence_id"), f"evidence[{index}].evidence_id")
        if evidence_id in by_id:
            raise ValueError(f"duplicate evidence_id: {evidence_id}")
        source = _nonempty_text(record.get("source"), f"evidence[{index}].source")
        observed_at = _timestamp(record.get("observed_at"), f"evidence[{index}].observed_at")
        digest = record.get("sha256")
        if not isinstance(digest, str) or not EVIDENCE_HASH_RE.fullmatch(digest):
            raise ValueError(f"evidence[{index}].sha256 must be 64 hexadecimal characters")
        digest = digest.lower()
        content = record.get("content")
        if content is not None:
            if not isinstance(content, str):
                raise ValueError(f"evidence[{index}].content must be text when supplied")
            computed = __import__("hashlib").sha256(content.encode("utf-8")).hexdigest()
            if computed != digest:
                raise ValueError(f"evidence[{index}] content does not match its SHA-256 digest")
            integrity = "content_verified"
        else:
            integrity = "digest_declared_not_content_verified"

        item = {
            "evidence_id": evidence_id,
            "source": source,
            "observed_at": observed_at,
            "sha256": digest,
            "integrity": integrity,
        }
        for optional in ("source_locator", "collector", "scope_ref", "media_type"):
            if optional in record:
                item[optional] = _nonempty_text(record[optional], f"evidence[{index}].{optional}")
        by_id[evidence_id] = item
        output.append(item)

    output.sort(key=lambda item: item["evidence_id"])
    return by_id, output


def _append_node(
    nodes: list[dict[str, Any]],
    node_types: dict[str, str],
    used_ids: set[str],
    node_id: Any,
    category: str,
    label: Any,
    index: int,
    field: str,
    **attributes: Any,
) -> None:
    value = _nonempty_text(node_id, f"{field}[{index}].id")
    if value in used_ids:
        raise ValueError(f"duplicate or colliding graph node id: {value}")
    display = _nonempty_text(label if label is not None else value, f"{field}[{index}].label")
    node = {"id": value, "kind": category, "label": display}
    node.update(attributes)
    nodes.append(node)
    node_types[value] = category
    used_ids.add(value)


def _add_assets(assets: Any, nodes: list[dict[str, Any]], node_types: dict[str, str], used_ids: set[str]) -> dict[str, str]:
    if not isinstance(assets, list):
        raise ValueError("assets must be an array")
    asset_ids: dict[str, str] = {}
    for index, asset in enumerate(assets):
        if not isinstance(asset, dict):
            raise ValueError(f"assets[{index}] must be an object")
        asset_id = _nonempty_text(asset.get("asset_id"), f"assets[{index}].asset_id")
        label = asset.get("name", asset_id)
        _append_node(nodes, node_types, used_ids, asset_id, "asset", label, index, "assets")
        asset_ids[asset_id] = asset_id
    return asset_ids


def _add_identities(records: Any, nodes: list[dict[str, Any]], node_types: dict[str, str], used_ids: set[str]) -> None:
    if not isinstance(records, list):
        raise ValueError("identities must be an array")
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(f"identities[{index}] must be an object")
        identity_type = _nonempty_text(record.get("identity_type"), f"identities[{index}].identity_type")
        if identity_type not in IDENTITY_TYPES:
            raise ValueError(f"identities[{index}] has unsupported identity_type {identity_type!r}")
        attributes = {"identity_type": identity_type}
        for field in ("provider", "external_id", "tenant_id"):
            if field in record:
                attributes[field] = _nonempty_text(record[field], f"identities[{index}].{field}")
        _append_node(
            nodes, node_types, used_ids,
            record.get("id"), "identity", record.get("name", record.get("id")),
            index, "identities", **attributes,
        )


def _add_network_entities(records: Any, nodes: list[dict[str, Any]], node_types: dict[str, str], used_ids: set[str]) -> None:
    if not isinstance(records, list):
        raise ValueError("network_entities must be an array")
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(f"network_entities[{index}] must be an object")
        network_type = _nonempty_text(record.get("network_type"), f"network_entities[{index}].network_type")
        if network_type not in NETWORK_TYPES:
            raise ValueError(f"network_entities[{index}] has unsupported network_type {network_type!r}")
        attributes = {"network_type": network_type}
        if network_type == "ip":
            try:
                attributes["address"] = ipaddress.ip_address(record.get("address")).compressed
            except (ValueError, TypeError) as exc:
                raise ValueError(f"network_entities[{index}].address must be an IP address") from exc
        elif network_type == "cidr":
            try:
                attributes["address"] = str(ipaddress.ip_network(record.get("address"), strict=True))
            except (ValueError, TypeError) as exc:
                raise ValueError(f"network_entities[{index}].address must be a strict CIDR network") from exc
        elif "address" in record:
            attributes["address"] = _nonempty_text(record["address"], f"network_entities[{index}].address")
        if "port" in record:
            port = record["port"]
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise ValueError(f"network_entities[{index}].port must be between 1 and 65535")
            attributes["port"] = port
        if "protocol" in record:
            protocol = _nonempty_text(record["protocol"], f"network_entities[{index}].protocol").lower()
            if protocol not in {"tcp", "udp", "icmp", "http", "https", "tls"}:
                raise ValueError(f"network_entities[{index}].protocol is unsupported")
            attributes["protocol"] = protocol
        _append_node(
            nodes, node_types, used_ids,
            record.get("id"), "network_entity", record.get("label", record.get("address", record.get("id"))),
            index, "network_entities", **attributes,
        )


def _add_cloud_resources(records: Any, nodes: list[dict[str, Any]], node_types: dict[str, str], used_ids: set[str]) -> None:
    if not isinstance(records, list):
        raise ValueError("cloud_resources must be an array")
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(f"cloud_resources[{index}] must be an object")
        attributes = {
            "provider": _nonempty_text(record.get("provider"), f"cloud_resources[{index}].provider").lower(),
            "account_id": _nonempty_text(record.get("account_id"), f"cloud_resources[{index}].account_id"),
            "resource_type": _nonempty_text(record.get("resource_type"), f"cloud_resources[{index}].resource_type"),
        }
        for field in ("region", "external_id", "tenant_id"):
            if field in record:
                attributes[field] = _nonempty_text(record[field], f"cloud_resources[{index}].{field}")
        _append_node(
            nodes, node_types, used_ids,
            record.get("id"), "cloud_resource", record.get("name", record.get("id")),
            index, "cloud_resources", **attributes,
        )


def _evaluate_findings(
    items: Any,
    node_types: dict[str, str],
    nodes: list[dict[str, Any]],
    used_ids: set[str],
    evidence_by_id: dict[str, dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not isinstance(items, list):
        raise ValueError("findings must be an array")
    edges: list[dict[str, Any]] = []
    unlinked_findings: list[dict[str, Any]] = []
    for index, finding in enumerate(items):
        if not isinstance(finding, dict):
            raise ValueError(f"findings[{index}] must be an object")
        finding_id = _nonempty_text(finding.get("finding_id"), f"findings[{index}].finding_id")
        if finding_id in used_ids:
            raise ValueError(f"duplicate or colliding graph node id: {finding_id}")
        severity = finding.get("severity", "unknown")
        if not isinstance(severity, str) or severity not in SEVERITY_RANK:
            raise ValueError(f"findings[{index}] has invalid severity")
        title = _nonempty_text(finding.get("title", finding_id), f"findings[{index}].title")
        asset_id = finding.get("asset_id")
        evidence_ref = finding.get("evidence_ref")
        if evidence_ref is not None:
            evidence_ref = _nonempty_text(evidence_ref, f"findings[{index}].evidence_ref")
            if evidence_by_id and evidence_ref not in evidence_by_id:
                raise ValueError(f"findings[{index}] references unknown evidence_id {evidence_ref!r}")
        node = {
            "id": finding_id,
            "kind": "finding",
            "label": title,
            "severity": severity,
        }
        if "source_tool" in finding:
            node["source_tool"] = _nonempty_text(finding["source_tool"], f"findings[{index}].source_tool")
        nodes.append(node)
        node_types[finding_id] = "finding"
        used_ids.add(finding_id)
        if asset_id is None:
            unlinked_findings.append({
                "finding_id": finding_id,
                "asset_id": None,
                "title": title,
                "severity": severity,
                "evidence_ref": evidence_ref,
                "reason": "no_explicit_asset_reference",
            })
            continue
        asset_ref = _nonempty_text(asset_id, f"findings[{index}].asset_id")
        if node_types.get(asset_ref) != "asset":
            unlinked_findings.append({
                "finding_id": finding_id,
                "asset_id": asset_ref,
                "title": title,
                "severity": severity,
                "evidence_ref": evidence_ref,
                "reason": "asset_not_in_inventory",
            })
            continue
        edges.append({
            "from": asset_ref,
            "to": finding_id,
            "relation": "has_finding",
            "evidence_ref": evidence_ref,
            "evidence_state": (
                evidence_by_id[evidence_ref]["integrity"]
                if evidence_ref in evidence_by_id
                else "unresolved_external_reference" if evidence_ref
                else "missing"
            ),
        })
    return edges, unlinked_findings


def _evaluate_relationships(
    records: Any,
    node_types: dict[str, str],
    evidence_by_id: dict[str, dict[str, Any]],
    used_edge_ids: set[str],
) -> list[dict[str, Any]]:
    if not isinstance(records, list):
        raise ValueError("relationships must be an array")
    if len(records) > MAX_EDGES:
        raise ValueError(f"relationships exceeds {MAX_EDGES} entries")
    edges: list[dict[str, Any]] = []
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(f"relationships[{index}] must be an object")
        edge_id = _nonempty_text(record.get("relationship_id"), f"relationships[{index}].relationship_id")
        if edge_id in used_edge_ids:
            raise ValueError(f"duplicate relationship_id: {edge_id}")
        used_edge_ids.add(edge_id)
        source = _nonempty_text(record.get("from"), f"relationships[{index}].from")
        target = _nonempty_text(record.get("to"), f"relationships[{index}].to")
        if source not in node_types or target not in node_types:
            raise ValueError(f"relationships[{index}] references an unknown node")
        relation = _nonempty_text(record.get("relation"), f"relationships[{index}].relation")
        endpoint_policy = RELATION_ENDPOINTS.get(relation)
        if endpoint_policy is None:
            raise ValueError(f"relationships[{index}] has unsupported relation {relation!r}")
        if node_types[source] not in endpoint_policy[0] or node_types[target] not in endpoint_policy[1]:
            raise ValueError(
                f"relationships[{index}] endpoint kinds are invalid for relation {relation!r}"
            )
        evidence_refs = record.get("evidence_refs")
        if evidence_refs is None:
            single = record.get("evidence_ref")
            evidence_refs = [single] if single is not None else []
        elif "evidence_ref" in record:
            raise ValueError(f"relationships[{index}] must use evidence_ref or evidence_refs, not both")
        if not isinstance(evidence_refs, list) or not evidence_refs:
            raise ValueError(f"relationships[{index}] requires at least one evidence reference")
        refs = [_nonempty_text(item, f"relationships[{index}].evidence_refs") for item in evidence_refs]
        if len(set(refs)) != len(refs):
            raise ValueError(f"relationships[{index}].evidence_refs contains duplicates")
        missing = sorted(set(refs) - set(evidence_by_id))
        if missing:
            raise ValueError(f"relationships[{index}] references unknown evidence: {', '.join(missing)}")
        edges.append({
            "edge_id": edge_id,
            "from": source,
            "to": target,
            "relation": relation,
            "evidence_refs": sorted(refs),
            "evidence_state": (
                "content_verified"
                if all(evidence_by_id[ref]["integrity"] == "content_verified" for ref in refs)
                else "digest_declared_not_content_verified"
            ),
        })
    return edges


def enumerate_candidate_paths(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    start: str,
    targets: list[str],
    max_depth: int = 8,
) -> dict[str, Any]:
    node_ids = {node["id"] for node in nodes}
    if start not in node_ids or any(target not in node_ids for target in targets):
        raise ValueError("path start and targets must reference known graph nodes")
    if not targets or len(set(targets)) != len(targets):
        raise ValueError("path targets must be a non-empty list of unique node IDs")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not 1 <= max_depth <= MAX_PATH_DEPTH:
        raise ValueError(f"max_depth must be between 1 and {MAX_PATH_DEPTH}")
    adjacency: dict[str, list[dict[str, Any]]] = {}
    for edge in edges:
        adjacency.setdefault(edge["from"], []).append(edge)
    for outgoing in adjacency.values():
        outgoing.sort(key=lambda edge: (edge["to"], edge["relation"], edge.get("edge_id", "")))

    target_set = set(targets)
    queue = deque([(start, [start], [])])
    paths = []
    expansions = 0
    truncated = False
    while queue:
        current, path, path_edges = queue.popleft()
        if current in target_set and current != start:
            evidence_complete = all(
                edge.get("evidence_state") == "content_verified" for edge in path_edges
            )
            paths.append({
                "nodes": path,
                "relationships": [
                    {
                        "edge_id": edge.get("edge_id"),
                        "relation": edge["relation"],
                        "evidence_refs": (
                            edge.get("evidence_refs") or
                            ([edge["evidence_ref"]] if edge.get("evidence_ref") else [])
                        ),
                    }
                    for edge in path_edges
                ],
                "evidence_complete": evidence_complete,
                "interpretation": "modeled_relationship_path_not_proof_of_compromise",
            })
            if len(paths) >= MAX_PATHS:
                truncated = bool(queue)
                break
            continue
        if len(path_edges) >= max_depth:
            continue
        for edge in adjacency.get(current, []):
            expansions += 1
            if expansions > MAX_PATH_EXPANSIONS:
                truncated = True
                break
            if edge["to"] not in path:
                queue.append((edge["to"], path + [edge["to"]], path_edges + [edge]))
        if truncated:
            break
    return {
        "start": start,
        "targets": targets,
        "max_depth": max_depth,
        "candidate_paths": paths,
        "truncated": truncated,
        "limitations": [
            "Paths use only explicitly supplied directed relationships.",
            "A modeled path is not proof of access, exploitability, or compromise.",
            "Missing evidence and incomplete inventories can hide or misstate paths.",
        ],
    }


def correlate(inventory: dict[str, Any], findings: dict[str, Any]) -> dict[str, Any]:
    assets = inventory.get("assets")
    if not isinstance(assets, list):
        raise ValueError("assets must be an array")
    evidence_by_id, evidence_output = _normalise_evidence(findings.get("evidence", []))

    nodes: list[dict[str, Any]] = []
    node_types: dict[str, str] = {}
    used_ids: set[str] = set()
    _add_assets(assets, nodes, node_types, used_ids)
    _add_identities(inventory.get("identities", []), nodes, node_types, used_ids)
    _add_network_entities(inventory.get("network_entities", []), nodes, node_types, used_ids)
    _add_cloud_resources(inventory.get("cloud_resources", []), nodes, node_types, used_ids)

    finding_edges, unlinked_findings = _evaluate_findings(
        findings.get("findings", []), node_types, nodes, used_ids, evidence_by_id
    )
    relationship_edges = _evaluate_relationships(
        findings.get("relationships", []), node_types, evidence_by_id, set()
    )
    edges = finding_edges + relationship_edges
    if len(nodes) > MAX_NODES:
        raise ValueError(f"graph exceeds {MAX_NODES} nodes")
    if len(edges) > MAX_EDGES:
        raise ValueError(f"graph exceeds {MAX_EDGES} edges")

    nodes.sort(key=lambda item: (item["kind"], item["id"]))
    edges.sort(key=lambda item: (item["from"], item["to"], item["relation"], item.get("edge_id", "")))
    unlinked_findings.sort(key=lambda item: item["finding_id"])
    highest = max(
        (SEVERITY_RANK[node["severity"]] for node in nodes if node["kind"] == "finding"),
        default=0,
    )
    evidence_referenced = {
        ref
        for edge in edges
        for ref in (
            edge.get("evidence_refs")
            or ([edge["evidence_ref"]] if edge.get("evidence_ref") else [])
        )
    }
    content_verified_edges = sum(
        edge.get("evidence_state") == "content_verified" for edge in edges
    )
    explicit_relationships = [edge for edge in edges if edge.get("edge_id")]
    content_verified_relationships = sum(
        edge.get("evidence_state") == "content_verified" for edge in explicit_relationships
    )
    finding_edges = [edge for edge in edges if not edge.get("edge_id")]
    findings_missing_evidence = sum(
        edge.get("evidence_state") in {"missing", "unresolved_external_reference"}
        for edge in finding_edges
    )
    findings_with_content_verified_evidence = sum(
        edge.get("evidence_state") == "content_verified" for edge in finding_edges
    )
    return {
        "schema_version": "1.1",
        "mode": "offline_explicit_evidence_graph",
        "network_activity": False,
        "nodes": nodes,
        "edges": edges,
        "evidence": evidence_output,
        "unlinked_findings": unlinked_findings,
        "summary": {
            "assets": sum(kind == "asset" for kind in node_types.values()),
            "identities": sum(kind == "identity" for kind in node_types.values()),
            "network_entities": sum(kind == "network_entity" for kind in node_types.values()),
            "cloud_resources": sum(kind == "cloud_resource" for kind in node_types.values()),
            "findings": sum(kind == "finding" for kind in node_types.values()),
            "edges": len(edges),
            "evidence_records": len(evidence_output),
            "evidence_referenced": len(evidence_referenced),
            "content_verified_evidence": sum(item["integrity"] == "content_verified" for item in evidence_output),
            "relationships_with_content_verified_evidence": content_verified_relationships,
            "edges_with_content_verified_evidence": content_verified_edges,
            "findings_with_content_verified_evidence": findings_with_content_verified_evidence,
            "findings_missing_evidence": findings_missing_evidence,
            "edges_without_evidence": sum(
                edge.get("evidence_state") in {"missing", "unresolved_external_reference"}
                for edge in edges
            ),
            "orphan_findings": len(unlinked_findings),
            "highest_severity_rank": highest,
        },
        "limitations": [
            "Only explicit node records and explicit relationship edges are modeled; no identity or network relationships are inferred.",
            "Relationships require references to known evidence metadata and a SHA-256 digest.",
            "Digest-only evidence is not content-verified; include evidence.content to verify the supplied bytes against the digest.",
            "A content-verified digest proves input integrity only, not that the source is truthful or the claim is correct.",
            "Severity labels are carried as supplied and are not exploitability or risk scores.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--findings", required=True)
    parser.add_argument("--path-from")
    parser.add_argument("--path-to", action="append")
    parser.add_argument("--max-depth", type=int, default=8)
    parser.add_argument("--out")
    args = parser.parse_args()
    try:
        graph = correlate(load(args.inventory), load(args.findings))
        if bool(args.path_from) != bool(args.path_to):
            raise ValueError("provide both --path-from and at least one --path-to")
        if args.path_from:
            graph["path_analysis"] = enumerate_candidate_paths(
                graph["nodes"], graph["edges"], args.path_from, args.path_to, args.max_depth
            )
        output = json.dumps(graph, indent=2, sort_keys=True) + "\n"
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
