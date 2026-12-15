import hashlib

import pytest

from exposuregraph.cli import correlate, enumerate_candidate_paths


def _verified_evidence(evidence_id="ev-1", content="authorized scanner observation"):
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    return {
        "evidence_id": evidence_id,
        "source": "scanner://assessment/123",
        "observed_at": "2026-12-15T08:00:00Z",
        "sha256": digest,
        "content": content,
    }


def _inventory():
    return {
        "assets": [{"asset_id": "asset:web", "name": "public web frontend"}],
        "identities": [
            {
                "id": "identity:deploy",
                "identity_type": "service_account",
                "name": "deployment identity",
                "provider": "aws",
            },
            {
                "id": "identity:reader",
                "identity_type": "role",
                "name": "read-only data role",
                "provider": "aws",
            },
        ],
        "network_entities": [
            {
                "id": "network:ip",
                "network_type": "ip",
                "address": "203.0.113.10",
            },
            {
                "id": "network:https",
                "network_type": "service",
                "address": "api.example.test",
                "port": 443,
                "protocol": "https",
            },
        ],
        "cloud_resources": [
            {
                "id": "cloud:bucket",
                "provider": "aws",
                "account_id": "123456789012",
                "region": "ap-south-1",
                "resource_type": "s3_bucket",
                "name": "sensitive-data",
            }
        ],
    }


def _findings():
    evidence = _verified_evidence()
    return {
        "evidence": [evidence],
        "findings": [
            {
                "finding_id": "finding:public",
                "asset_id": "asset:web",
                "title": "Public service exposure",
                "severity": "high",
                "evidence_ref": "ev-1",
                "source_tool": "SurfaceScout",
            }
        ],
        "relationships": [
            {
                "relationship_id": "rel:assume",
                "from": "identity:deploy",
                "to": "identity:reader",
                "relation": "assumes_role",
                "evidence_ref": "ev-1",
            },
            {
                "relationship_id": "rel:permission",
                "from": "identity:reader",
                "to": "cloud:bucket",
                "relation": "has_permission",
                "evidence_refs": ["ev-1"],
            },
            {
                "relationship_id": "rel:exposure",
                "from": "cloud:bucket",
                "to": "network:https",
                "relation": "exposes",
                "evidence_ref": "ev-1",
            },
            {
                "relationship_id": "rel:network",
                "from": "asset:web",
                "to": "network:ip",
                "relation": "connects_to",
                "evidence_ref": "ev-1",
            },
        ],
    }


def test_explicit_asset_finding_link_is_preserved_and_evidence_state_reported():
    result = correlate(
        {"assets": [{"asset_id": "a"}]},
        {
            "evidence": [_verified_evidence()],
            "findings": [
                {
                    "finding_id": "f",
                    "asset_id": "a",
                    "severity": "high",
                    "evidence_ref": "ev-1",
                }
            ],
        },
    )
    assert result["edges"][0]["relation"] == "has_finding"
    assert result["edges"][0]["evidence_state"] == "content_verified"
    assert result["summary"]["findings_missing_evidence"] == 0


def test_legacy_orphan_findings_are_preserved_not_attached_to_guessed_assets():
    result = correlate(
        {"assets": [{"asset_id": "a"}]},
        {"findings": [{"finding_id": "orphan", "asset_id": "missing"}]},
    )
    assert result["edges"] == []
    assert result["unlinked_findings"][0]["reason"] == "asset_not_in_inventory"
    assert result["summary"]["orphan_findings"] == 1


def test_missing_finding_evidence_is_not_counted_as_verified():
    result = correlate(
        {"assets": [{"asset_id": "a"}]},
        {"findings": [{"finding_id": "f", "asset_id": "a", "evidence_ref": "external-1"}]},
    )
    assert result["edges"][0]["evidence_state"] == "unresolved_external_reference"
    assert result["summary"]["edges_without_evidence"] == 1


def test_evidence_digest_is_recomputed_when_content_is_supplied():
    with pytest.raises(ValueError, match="does not match its SHA-256"):
        correlate(
            {"assets": []},
            {
                "evidence": [
                    {
                        **_verified_evidence(),
                        "content": "tampered evidence",
                    }
                ],
                "findings": [],
            },
        )


def test_digest_only_evidence_is_not_reported_as_content_verified():
    record = _verified_evidence()
    record.pop("content")
    result = correlate(
        {"assets": []},
        {
            "evidence": [record],
            "findings": [],
        },
    )
    assert result["evidence"][0]["integrity"] == "digest_declared_not_content_verified"
    assert result["summary"]["content_verified_evidence"] == 0


def test_evidence_requires_source_timestamp_and_sha256():
    malformed = _verified_evidence()
    malformed["sha256"] = "not-a-digest"
    with pytest.raises(ValueError, match="64 hexadecimal"):
        correlate({"assets": []}, {"evidence": [malformed], "findings": []})


def test_duplicate_evidence_ids_are_rejected():
    evidence = _verified_evidence()
    with pytest.raises(ValueError, match="duplicate evidence_id"):
        correlate(
            {"assets": []},
            {"evidence": [evidence, evidence], "findings": []},
        )


def test_unknown_evidence_reference_on_explicit_relationship_is_rejected():
    with pytest.raises(ValueError, match="unknown evidence"):
        correlate(
            _inventory(),
            {
                "relationships": [
                    {
                        "relationship_id": "rel:1",
                        "from": "identity:deploy",
                        "to": "cloud:bucket",
                        "relation": "has_permission",
                        "evidence_ref": "not-present",
                    }
                ],
                "evidence": [],
                "findings": [],
            },
        )


def test_identity_network_and_cloud_relationships_are_explicit_and_typed():
    result = correlate(_inventory(), _findings())
    kinds = {node["id"]: node["kind"] for node in result["nodes"]}
    assert kinds["identity:deploy"] == "identity"
    assert kinds["identity:reader"] == "identity"
    assert kinds["network:ip"] == "network_entity"
    assert kinds["cloud:bucket"] == "cloud_resource"
    assert result["summary"]["identities"] == 2
    assert result["summary"]["network_entities"] == 2
    assert result["summary"]["cloud_resources"] == 1
    assert result["summary"]["relationships_with_content_verified_evidence"] == 4


def test_relationships_are_not_inferred_from_nodes_without_explicit_edges():
    result = correlate(_inventory(), {"evidence": [], "findings": []})
    assert result["edges"] == []
    assert result["summary"]["edges"] == 0


def test_candidate_path_connects_explicit_identity_permission_and_exposure_edges():
    result = correlate(_inventory(), _findings())
    paths = enumerate_candidate_paths(
        result["nodes"],
        result["edges"],
        "identity:deploy",
        ["network:https"],
        max_depth=4,
    )
    assert len(paths["candidate_paths"]) == 1
    path = paths["candidate_paths"][0]
    assert path["nodes"] == [
        "identity:deploy",
        "identity:reader",
        "cloud:bucket",
        "network:https",
    ]
    assert path["evidence_complete"] is True
    assert path["interpretation"] == "modeled_relationship_path_not_proof_of_compromise"


def test_digest_only_edge_path_is_not_claimed_as_content_verified():
    record = _verified_evidence()
    record.pop("content")
    data = _findings()
    data["evidence"] = [record]
    result = correlate(_inventory(), data)
    paths = enumerate_candidate_paths(
        result["nodes"], result["edges"], "identity:deploy", ["network:https"]
    )
    assert paths["candidate_paths"][0]["evidence_complete"] is False


def test_invalid_identity_type_is_rejected():
    inventory = _inventory()
    inventory["identities"][0]["identity_type"] = "unknown_identity"
    with pytest.raises(ValueError, match="unsupported identity_type"):
        correlate(inventory, {"findings": []})


def test_invalid_network_address_is_rejected():
    inventory = _inventory()
    inventory["network_entities"][0]["address"] = "not-an-ip"
    with pytest.raises(ValueError, match="must be an IP address"):
        correlate(inventory, {"findings": []})


def test_cloud_resource_requires_account_and_provider():
    inventory = _inventory()
    del inventory["cloud_resources"][0]["account_id"]
    with pytest.raises(ValueError, match="account_id"):
        correlate(inventory, {"findings": []})


def test_relationship_cannot_connect_incompatible_node_kinds():
    with pytest.raises(ValueError, match="endpoint kinds are invalid"):
        correlate(
            _inventory(),
            {
                "evidence": [_verified_evidence()],
                "findings": [],
                "relationships": [
                    {
                        "relationship_id": "bad:edge",
                        "from": "identity:deploy",
                        "to": "network:ip",
                        "relation": "assumes_role",
                        "evidence_ref": "ev-1",
                    }
                ],
            },
        )


def test_unknown_relationship_node_is_rejected():
    with pytest.raises(ValueError, match="unknown node"):
        correlate(
            _inventory(),
            {
                "evidence": [_verified_evidence()],
                "findings": [],
                "relationships": [
                    {
                        "relationship_id": "missing:node",
                        "from": "identity:deploy",
                        "to": "cloud:not-present",
                        "relation": "has_permission",
                        "evidence_ref": "ev-1",
                    }
                ],
            },
        )


def test_unknown_relationship_type_is_rejected():
    with pytest.raises(ValueError, match="unsupported relation"):
        correlate(
            _inventory(),
            {
                "evidence": [_verified_evidence()],
                "findings": [],
                "relationships": [
                    {
                        "relationship_id": "unknown:type",
                        "from": "identity:deploy",
                        "to": "cloud:bucket",
                        "relation": "grants_everything",
                        "evidence_ref": "ev-1",
                    }
                ],
            },
        )


def test_duplicate_node_ids_across_categories_are_rejected():
    inventory = _inventory()
    inventory["identities"][0]["id"] = "asset:web"
    with pytest.raises(ValueError, match="duplicate or colliding"):
        correlate(inventory, {"findings": []})


def test_duplicate_relationship_ids_are_rejected():
    result = _findings()
    first = result["relationships"][0]
    result["relationships"].append(dict(first))
    with pytest.raises(ValueError, match="duplicate relationship_id"):
        correlate(_inventory(), result)


def test_duplicate_asset_ids_are_rejected():
    with pytest.raises(ValueError, match="duplicate or colliding"):
        correlate(
            {"assets": [{"asset_id": "a"}, {"asset_id": "a"}]},
            {"findings": []},
        )


def test_invalid_severity_is_rejected():
    with pytest.raises(ValueError, match="invalid severity"):
        correlate(
            {"assets": [{"asset_id": "a"}]},
            {"findings": [{"finding_id": "f", "asset_id": "a", "severity": "urgent"}]},
        )


def test_finding_and_relationship_evidence_is_deterministic():
    first = correlate(_inventory(), _findings())
    second = correlate(_inventory(), _findings())
    assert first == second
    assert first["summary"]["evidence_records"] == 1
    assert first["summary"]["evidence_referenced"] == 1


def test_candidate_path_rejects_unknown_node_and_depth_over_limit():
    nodes = [{"id": "a", "kind": "asset"}, {"id": "b", "kind": "asset"}]
    with pytest.raises(ValueError, match="known graph nodes"):
        enumerate_candidate_paths(nodes, [], "missing", ["b"])
    with pytest.raises(ValueError, match="max_depth"):
        enumerate_candidate_paths(nodes, [], "a", ["b"], max_depth=99)


def test_candidate_path_search_terminates_on_cycles():
    nodes = [
        {"id": "a", "kind": "identity"},
        {"id": "b", "kind": "identity"},
        {"id": "c", "kind": "cloud_resource"},
    ]
    edges = [
        {"edge_id": "1", "from": "a", "to": "b", "relation": "assumes_role", "evidence_refs": ["ev"], "evidence_state": "content_verified"},
        {"edge_id": "2", "from": "b", "to": "a", "relation": "assumes_role", "evidence_refs": ["ev"], "evidence_state": "content_verified"},
        {"edge_id": "3", "from": "b", "to": "c", "relation": "has_permission", "evidence_refs": ["ev"], "evidence_state": "content_verified"},
    ]
    result = enumerate_candidate_paths(nodes, edges, "a", ["c"], max_depth=4)
    assert len(result["candidate_paths"]) == 1
    assert result["candidate_paths"][0]["nodes"] == ["a", "b", "c"]


def test_old_explicit_asset_finding_graph_still_works():
    result = correlate(
        {"assets": [{"asset_id": "a"}, {"asset_id": "b"}]},
        {
            "findings": [
                {"finding_id": "f", "asset_id": "a", "severity": "high"},
                {"finding_id": "orphan", "asset_id": "missing"},
            ]
        },
    )
    assert result["edges"][0]["relation"] == "has_finding"
    assert result["edges"][0]["from"] == "a"
    assert result["unlinked_findings"][0]["finding_id"] == "orphan"
