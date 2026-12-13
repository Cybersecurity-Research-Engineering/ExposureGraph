import pytest
from exposuregraph.cli import correlate

def test_only_explicit_asset_edges_are_created():
 r=correlate({"assets":[{"asset_id":"a"},{"asset_id":"b"}]},{"findings":[{"finding_id":"f","asset_id":"a","severity":"high"},{"finding_id":"orphan","asset_id":"missing"}]})
 assert r["edges"]==[{"from":"a","to":"f","relation":"has_finding","evidence_ref":None}]
 assert r["summary"]["findings_linked"]==1

def test_duplicate_asset_ids_rejected():
 with pytest.raises(ValueError):correlate({"assets":[{"asset_id":"a"},{"asset_id":"a"}]},{"findings":[]})

def test_invalid_severity_rejected():
 with pytest.raises(ValueError):correlate({"assets":[{"asset_id":"a"}]},{"findings":[{"asset_id":"a","severity":"urgent"}]})


def test_rejects_duplicate_finding_ids():
    graph_input = {"assets": [{"asset_id": "a"}]}
    findings = {"findings": [{"asset_id": "a", "finding_id": "same"}, {"asset_id": "a", "finding_id": "same"}]}
    with pytest.raises(ValueError):
        correlate(graph_input, findings)

def test_rejects_finding_id_colliding_with_asset():
    with pytest.raises(ValueError):
        correlate({"assets": [{"asset_id": "node"}]}, {"findings": [{"asset_id": "node", "finding_id": "node"}]})

def test_reports_orphans_and_sorts_output():
    result = correlate(
        {"assets": [{"asset_id": "b"}, {"asset_id": "a"}]},
        {"findings": [{"asset_id": "missing"}, {"asset_id": "a", "finding_id": "f"}]},
    )
    assert result["summary"]["orphan_findings"] == 1
    assert result["nodes"] == sorted(result["nodes"], key=lambda item: (item["kind"], item["id"]))
