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
