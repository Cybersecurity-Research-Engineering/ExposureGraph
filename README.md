# ExposureGraph

Deterministic, explainable correlation of assets and findings from local evidence.

## Quick start

Requires Python 3.11+.

```bash
python -m pip install .
exposure-graph --inventory inventory.json --findings findings.json
```

Inventory:

```json
{"assets":[{"asset_id":"host-1","name":"production-api"}]}
```

Findings:

```json
{"findings":[{"finding_id":"finding-1","asset_id":"host-1","title":"Example finding","severity":"high","evidence_ref":"evidence-1"}]}
```

Only explicit `asset_id` references create graph edges. Orphan findings are not attached to guessed assets. Output is sorted deterministic JSON.

## Safety and limitations

Local-file processing only; no network discovery, cloud API access, remediation or inference of reachability. This MVP is an evidence-link graph, not a full attack/exposure graph. Severity labels are validated but not converted into exploitability claims. Inputs are bounded to 10 MB; duplicate keys and invalid UTF-8 are rejected.

## Development

```bash
python -m pip install -e . pytest
pytest -q
```

CI covers Python 3.11–3.13. Not production-ready.
