# Reports

PQC-Forge writes versioned reports. Recommended workflow:

```bash
# 1. Produce JSON (the canonical machine-readable form).
pqc-forge scan . --format json --output inventory.json

# 2. Validate it against the generated schema.
pqc-forge report schema --output schemas/
pqc-forge report validate inventory.json

# 3. Render for humans.
pqc-forge report render inventory.json --format html --output inventory.html

# 4. Render for code scanning.
pqc-forge report render inventory.json --format sarif --output inventory.sarif

# 5. Export with a deterministic default name.
pqc-forge report export inventory.json --format html
```

`report render` infers the format from `--output` when `--format` is omitted.
Terminal output cannot be written to a file.

Treat reports as potentially sensitive: they contain paths and evidence
excerpts. They are redacted, but pattern-based redaction is not a guarantee.
Review before sharing outside your organization.
