# ExposureGraph

Deterministic, explainable exposure correlation from explicit asset, identity, network and cloud-resource records. ExposureGraph creates no inferred relationship edges: every graph edge is tied to an explicit input relationship or a finding's explicit asset reference.

## Quick start

Requires Python 3.11+.

```bash
python -m pip install .
exposure-graph --inventory inventory.json --findings findings.json
```

Inventory example:

```json
{
  "assets": [
    {"asset_id": "asset:web", "name": "public web frontend"}
  ],
  "identities": [
    {
      "id": "identity:deploy",
      "identity_type": "service_account",
      "provider": "aws"
    },
    {
      "id": "identity:reader",
      "identity_type": "role",
      "provider": "aws"
    }
  ],
  "network_entities": [
    {"id": "network:ip", "network_type": "ip", "address": "203.0.113.10"},
    {
      "id": "network:https",
      "network_type": "service",
      "address": "api.example.test",
      "port": 443,
      "protocol": "https"
    }
  ],
  "cloud_resources": [
    {
      "id": "cloud:bucket",
      "provider": "aws",
      "account_id": "123456789012",
      "region": "ap-south-1",
      "resource_type": "s3_bucket",
      "name": "sensitive-data"
    }
  ]
}
```

Findings, evidence and explicit relationships:

```json
{
  "evidence": [
    {
      "evidence_id": "ev-1",
      "source": "scanner://assessment/123",
      "observed_at": "2026-12-15T08:00:00Z",
      "sha256": "<64 hex characters>",
      "source_locator": "report.json"
    }
  ],
  "findings": [
    {
      "finding_id": "finding:public",
      "asset_id": "asset:web",
      "title": "Public service exposure",
      "severity": "high",
      "evidence_ref": "ev-1",
      "source_tool": "SurfaceScout"
    }
  ],
  "relationships": [
    {
      "relationship_id": "rel:assume",
      "from": "identity:deploy",
      "to": "identity:reader",
      "relation": "assumes_role",
      "evidence_ref": "ev-1"
    },
    {
      "relationship_id": "rel:permission",
      "from": "identity:reader",
      "to": "cloud:bucket",
      "relation": "has_permission",
      "evidence_refs": ["ev-1"]
    },
    {
      "relationship_id": "rel:exposure",
      "from": "cloud:bucket",
      "to": "network:https",
      "relation": "exposes",
      "evidence_ref": "ev-1"
    },
    {
      "relationship_id": "rel:network",
      "from": "asset:web",
      "to": "network:ip",
      "relation": "connects_to",
      "evidence_ref": "ev-1"
    }
  ]
}
```

The digest placeholder is illustrative. Replace it with the real SHA-256 of the referenced evidence artifact. When a local text artifact is included in an evidence record as `content`, ExposureGraph recomputes its UTF-8 SHA-256 and rejects a mismatch; the content itself is not copied into the output graph. Without inline content, a digest is recorded but cannot be independently recomputed by this local workflow.

## Node types

- Assets: stable `asset_id` and optional `name`.
- Identities: `human`, `service_account`, `service_principal`, `managed_identity`, `workload_identity`, `machine_identity`, `role`, or `group`.
- Network entities: `domain`, `ip`, `cidr`, `service`, or `endpoint`.
- Cloud resources: provider, account identifier, resource type, optional region and external identifiers.
- Findings: stable identifier, severity label and optional explicit asset reference.

Node IDs must be unique across all categories. References must point to known node IDs. A finding that does not reference a known asset is preserved in `unlinked_findings`, not attached to a guessed node.

## Supported directed relationships

`resolves_to`, `connects_to`, `assumes_role`, `member_of`, `trusts`, `has_permission`, `attached_to`, `runs`, `exposes`, `accesses`, `depends_on`, `has_finding`, `routes_to`, and `uses_identity`.

Each relationship has a constrained source/target node category. A relationship requires a unique `relationship_id` and at least one `evidence_ref` or `evidence_refs` entry. Each reference must resolve to an evidence record. Unsupported relationship labels, invalid endpoint categories, unknown nodes, and unresolved evidence references are rejected.

## Bounded candidate path analysis

Use `--path-from` and one or more `--path-to` values to enumerate directed paths using only explicit graph edges:

```bash
exposure-graph \
  --inventory inventory.json \
  --findings findings.json \
  --path-from identity:deploy \
  --path-to network:https \
  --max-depth 8
```

Path traversal avoids cycles within individual candidate paths. The default depth is 8; the hard maximum is 12. Expansion and output path counts are bounded. The result reports truncation and whether every edge is backed by content-verified evidence. A path is a modeled relationship path, not proof of effective access, vulnerability, exploitability or compromise.

## Evidence interpretation

- Evidence requires a unique ID, source, timezone-aware observation timestamp and a 64-character SHA-256 digest.
- Inline text content is hashed and checked. Digest-only evidence is marked `digest_declared_not_content_verified`.
- A content-verified digest proves only that the supplied bytes match the digest. It does not prove that the originating sensor was trustworthy or that the assertion is true.
- Finding attachments and explicit relationships have separate evidence-completeness metrics.
- Missing or orphan findings are preserved for investigation. No entity or edge is inferred from matching labels, hostnames, names, IP strings or severity.
- Severity labels are passed through as supplied. ExposureGraph does not convert them into exploitability or risk scores.

## Safety and limitations

Local-file processing only. There are no network discovery operations, cloud API calls, authentication attempts, remediation actions or target modifications. Inputs are bounded to 10 MB. Duplicate JSON keys, invalid UTF-8 and non-standard JSON numeric constants are rejected. Inventory incompleteness, stale evidence, false source assertions and omitted relationships can still cause incomplete results.

## Development

```bash
python -m pip install -e . pytest
pytest -q
```

CI covers Python 3.11–3.13. This is an MVP, not a production-readiness or security-effectiveness claim.
