# Pattern file format

Patterns are JSON objects. Each pattern must define:

- `name`: human-readable pattern name.
- `description`: explanation of the pattern.
- `scope`: either `asset` or `simulation`.
- `badPattern`: Cypher fragments that form the detection query.
- `mitigation`: Cypher fragments used by `--apply-mitigations`.

Example:

```json
{
  "shared_admin_credential": {
    "name": "Shared admin credential",
    "description": "A shared administrative credential is used by multiple applications.",
    "scope": "asset",
    "badPattern": [
      "MATCH p1 = ...",
      "RETURN p1"
    ],
    "mitigation": [
      "SET ..."
    ]
  },
  "credential_reuse": {
    "name": "Credential reuse",
    "description": "An attacker obtains and subsequently uses a credential.",
    "scope": "simulation",
    "badPattern": [
      "MATCH p1 = ...",
      "MATCH p2 = ...",
      "RETURN p1, p2"
    ],
    "mitigation": [
      "SET ..."
    ]
  }
}
```

`scope` is explicit. The application does not execute the query just to discover its scope.

- `asset` patterns are executed once after the asset graph is loaded.
- `simulation` patterns are executed once for every simulation after that simulation is ingested.

The previous `badAtkGraphPattern` field is intentionally removed.
