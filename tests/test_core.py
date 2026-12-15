import pytest

from exposuregraph.cli import correlate


def test_only_explicit_asset_edges_are_created():
    result = correlate(
        {"assets": [{"asset_id": "a"}, {"asset_id": "b"}]},
        {
            "findings": [
                {"finding_id": "f", "asset_id": "a", "severity": "high"},
                {"finding_id": "orphan", "asset_id": "missing"},
            ]
        },
    )
    assert result["edges"] == [
        {"from": "a", "to": "f", "relation": "has_finding", "evidence_ref": None}
    ]
    assert result["summary"]["findings_linked"] == 1
    assert result["unlinked_findings"] == [
        {
            "finding_id": "orphan",
            "asset_id": "missing",
            "title": "orphan",
            "severity": "unknown",
            "evidence_ref": None,
            "reason": "asset_not_in_inventory",
        }
    ]


def test_duplicate_asset_ids_rejected():
    with pytest.raises(ValueError):
        correlate(
            {"assets": [{"asset_id": "a"}, {"asset_id": "a"}]},
            {"findings": []},
        )


def test_invalid_severity_rejected():
    with pytest.raises(ValueError):
        correlate(
            {"assets": [{"asset_id": "a"}]},
            {"findings": [{"finding_id": "bad-severity", "asset_id": "a", "severity": "urgent"}]},
        )


def test_rejects_duplicate_finding_ids():
    graph_input = {"assets": [{"asset_id": "a"}]}
    findings = {
        "findings": [
            {"asset_id": "a", "finding_id": "same"},
            {"asset_id": "a", "finding_id": "same"},
        ]
    }
    with pytest.raises(ValueError):
        correlate(graph_input, findings)


def test_rejects_finding_id_colliding_with_asset():
    with pytest.raises(ValueError):
        correlate(
            {"assets": [{"asset_id": "node"}]},
            {"findings": [{"asset_id": "node", "finding_id": "node"}]},
        )


def test_reports_unlinked_findings_and_sorts_output():
    result = correlate(
        {"assets": [{"asset_id": "b"}, {"asset_id": "a"}]},
        {
            "findings": [
                {"finding_id": "z-orphan", "asset_id": "missing"},
                {"finding_id": "f", "asset_id": "a"},
            ]
        },
    )
    assert result["summary"]["orphan_findings"] == 1
    assert result["unlinked_findings"][0]["finding_id"] == "z-orphan"
    assert result["nodes"] == sorted(result["nodes"], key=lambda item: (item["kind"], item["id"]))


def test_rejects_missing_finding_identity():
    with pytest.raises(ValueError, match="requires a non-empty finding_id"):
        correlate({"assets": [{"asset_id": "a"}]}, {"findings": [{"asset_id": "a"}]})


def test_rejects_blank_evidence_reference():
    with pytest.raises(ValueError, match="evidence_ref must be non-empty"):
        correlate(
            {"assets": [{"asset_id": "a"}]},
            {"findings": [{"finding_id": "f", "asset_id": "a", "evidence_ref": "  "}]},
        )


def test_reports_findings_with_missing_evidence():
    result = correlate(
        {"assets": [{"asset_id": "a"}]},
        {"findings": [{"finding_id": "f", "asset_id": "a"}]},
    )
    assert result["summary"]["findings_missing_evidence"] == 1
