# Examples

These examples are intentionally small and safe to scan. They contain
deliberate classical cryptography so that the inventory and migration engines
produce findings.

| Path | Purpose |
| --- | --- |
| `sample-project/` | A tiny service with classical crypto, a TLS config, a CI-style YAML file, and one PQC/hybrid reference. |
| `config/pqc-forge.toml` | A conservative starting configuration. |
| `policies/migration-policy.toml` | A strict migration policy used by `migrate assess`. |
| `ci/github-actions-pqc-forge.yml` | Copy-paste CI job with inventory and migration gates. |
| `reports/` | Notes on generating and validating reports. |

## Run against the sample

From the repository root:

```bash
# Inventory
pqc-forge scan examples/sample-project --format json --output /tmp/sample-inventory.json --no-save

# Migration assessment with policy
pqc-forge migrate assess examples/sample-project \
  --policy examples/policies/migration-policy.toml \
  --format json --output /tmp/sample-migration.json --no-save

# Render HTML
pqc-forge report render /tmp/sample-inventory.json --format html --output /tmp/sample.html
```

Do not use `--fail-on high` on the sample unless you expect a nonzero exit; the
sample deliberately contains RSA and ECDSA.

## Using the config

```bash
pqc-forge --config examples/config/pqc-forge.toml scan examples/sample-project
```

The example config is conservative: storage is enabled under the platform data
directory, external TLS inspection is off, and scan limits are modest.
