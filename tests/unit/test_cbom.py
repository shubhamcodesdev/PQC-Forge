"""Unit tests for CycloneDX 1.6 CBOM export and validation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pqc_forge.cbom import (
    CYCLONEDX_BOM_FORMAT,
    CYCLONEDX_JSON_SCHEMA,
    CYCLONEDX_SPEC_VERSION,
    build_cbom,
    cbom_from_report_dict,
    render_cbom_json,
    validate_cbom,
    validate_cbom_or_raise,
)
from pqc_forge.errors import ReportError
from pqc_forge.models import (
    AlgorithmClass,
    AlgorithmFamily,
    CertificateInfo,
    Confidence,
    FindingContext,
    HndlAssessment,
    HndlExposure,
    MigrationReport,
    QuantumRisk,
    ScanFinding,
    ScanReport,
    ScanSummary,
    TlsReport,
)


def _banking_scan_report() -> ScanReport:
    return ScanReport(
        tool={"name": "pqc-forge", "version": "0.1.0"},
        timestamp="2026-12-05T00:00:00+00:00",
        platform={"os": "Linux"},
        target="/synthetic/core-banking-gateway",
        config={},
        findings=[
            ScanFinding(
                id="f-rsa",
                rule_id="classical.rsa.usage",
                file="src/settlement_signer.py",
                line=42,
                column=5,
                algorithm="RSA",
                family=AlgorithmFamily.RSA,
                algorithm_class=AlgorithmClass.SIGNATURE,
                quantum_risk=QuantumRisk.VULNERABLE_SHOR,
                context=FindingContext.SOURCE,
                language="python",
                confidence=0.95,
                evidence="rsa.generate_private_key(public_exponent=65537, key_size=2048)",
            ),
            ScanFinding(
                id="f-mlkem",
                rule_id="pqc.ml_kem.usage",
                file="src/swift_channel.py",
                line=18,
                column=1,
                algorithm="ML-KEM-768",
                family=AlgorithmFamily.ML_KEM,
                algorithm_class=AlgorithmClass.KEM,
                quantum_risk=QuantumRisk.PQC,
                context=FindingContext.SOURCE,
                language="python",
                confidence=0.92,
                evidence="MLKEM768PrivateKey.generate()",
            ),
            ScanFinding(
                id="f-tls",
                rule_id="tls.protocol.1_2",
                file="deploy/nginx-payments.conf",
                line=12,
                column=1,
                algorithm="TLS 1.2",
                family=AlgorithmFamily.TLS,
                algorithm_class=AlgorithmClass.TLS_CONFIGURATION,
                quantum_risk=QuantumRisk.VULNERABLE_SHOR,
                context=FindingContext.CONFIGURATION,
                language="config",
                confidence=0.85,
                evidence="ssl_protocols TLSv1.2;",
            ),
            ScanFinding(
                id="f-dep",
                rule_id="dep.cryptography",
                file="requirements.txt",
                line=3,
                column=1,
                algorithm="cryptography",
                family=AlgorithmFamily.UNKNOWN,
                algorithm_class=AlgorithmClass.UNKNOWN,
                quantum_risk=QuantumRisk.UNKNOWN,
                context=FindingContext.DEPENDENCY_MANIFEST,
                language="text",
                confidence=0.80,
                evidence="cryptography>=50.0",
            ),
            ScanFinding(
                id="f-unknown",
                rule_id="custom.proprietary.cipher",
                file="src/legacy_hsm_bridge.c",
                line=99,
                column=3,
                algorithm="ProprietaryBankCipher",
                family=AlgorithmFamily.UNKNOWN,
                algorithm_class=AlgorithmClass.UNKNOWN,
                quantum_risk=QuantumRisk.UNKNOWN,
                context=FindingContext.SOURCE,
                language="c",
                confidence=0.50,
                evidence="invoke_proprietary_bank_cipher()",
            ),
        ],
        summary=ScanSummary(
            files_scanned=4,
            findings_total=5,
            findings_active=5,
            pqc_references=1,
            classical_references=2,
        ),
        limitations=["Heuristic scan only."],
    )


def test_cbom_schema_compliance_and_assets() -> None:
    scan = _banking_scan_report()
    doc = build_cbom(scan_report=scan, deterministic=True)
    payload = doc.to_cdx_dict()

    assert payload["bomFormat"] == CYCLONEDX_BOM_FORMAT
    assert payload["specVersion"] == CYCLONEDX_SPEC_VERSION
    assert payload["$schema"] == CYCLONEDX_JSON_SCHEMA

    result = validate_cbom(payload)
    assert result.valid, result.errors
    assert result.cryptographic_asset_count == 4  # RSA, ML-KEM-768, TLS 1.2, ProprietaryBankCipher

    by_name = {comp["name"]: comp for comp in payload["components"]}
    assert by_name["ML-KEM-768"]["cryptoProperties"]["oid"] == "2.16.840.1.101.3.4.4.2"
    assert (
        by_name["ML-KEM-768"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"]
        == 3
    )
    assert (
        by_name["RSA"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    )
    assert by_name["TLS 1.2"]["cryptoProperties"]["assetType"] == "protocol"
    assert by_name["TLS 1.2"]["cryptoProperties"]["protocolProperties"]["version"] == "1.2"
    assert by_name["cryptography dependency reference"]["type"] == "library"

    # Unsupported/unknown algorithm must NOT fabricate OID or quantum level.
    unknown_props = by_name["ProprietaryBankCipher"]["cryptoProperties"]
    assert "oid" not in unknown_props
    assert unknown_props["algorithmProperties"]["primitive"] == "unknown"
    assert "nistQuantumSecurityLevel" not in unknown_props["algorithmProperties"]

    # Provenance evidence preserved.
    assert by_name["RSA"]["evidence"]["occurrences"][0]["location"] == "src/settlement_signer.py"
    assert by_name["RSA"]["evidence"]["occurrences"][0]["line"] == 42


def test_cbom_deterministic_export() -> None:
    scan = _banking_scan_report()
    first = render_cbom_json(build_cbom(scan_report=scan, deterministic=True))
    second = render_cbom_json(build_cbom(scan_report=scan, deterministic=True))
    assert first == second


def test_cbom_tls_certificate_and_missing_metadata() -> None:
    tls = TlsReport(
        tool={"name": "pqc-forge", "version": "0.1.0"},
        timestamp="2026-12-05T00:00:00+00:00",
        platform={"os": "Linux"},
        target="payments.example-bank.internal",
        port=443,
        authorized=True,
        connected=True,
        tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        key_exchange_group="X25519MLKEM768",
        hybrid_negotiated=True,
        pqc_negotiated=True,
        certificate=CertificateInfo(
            subject="CN=payments.example-bank.internal",
            issuer="CN=Example Bank Internal CA",
            serial_hex="01ab",
            not_before="2026-01-01T00:00:00Z",
            not_after="2027-01-01T00:00:00Z",
            signature_algorithm="ecdsa-with-SHA256",
            public_key_algorithm="EC",
            public_key_bits=256,
            sha256_fingerprint="a" * 64,
        ),
    )
    doc = build_cbom(tls_report=tls, deterministic=True)
    payload = doc.to_cdx_dict()
    result = validate_cbom(payload)
    assert result.valid, result.errors
    cert_assets = [
        c
        for c in payload["components"]
        if c["type"] == "cryptographic-asset"
        and c["cryptoProperties"]["assetType"] == "certificate"
    ]
    assert len(cert_assets) == 1
    assert cert_assets[0]["cryptoProperties"]["certificateProperties"]["subjectName"] == (
        "CN=payments.example-bank.internal"
    )

    # Disconnected TLS report should still produce valid CBOM with limitation note.
    disconnected = TlsReport(
        tool={"name": "pqc-forge", "version": "0.1.0"},
        timestamp="2026-12-05T00:00:00+00:00",
        platform={"os": "Linux"},
        target="offline.example-bank.internal",
        port=8443,
        authorized=True,
        connected=False,
    )
    disc_doc = build_cbom(tls_report=disconnected, deterministic=True)
    assert validate_cbom(disc_doc.to_cdx_dict()).valid


def test_cbom_validation_rejects_malformed_inputs() -> None:
    assert not validate_cbom(["not", "an", "object"]).valid
    bad_spec = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "serialNumber": "not-a-uuid",
        "version": 1,
        "metadata": {"timestamp": "2026-12-05T00:00:00Z"},
        "components": [],
    }
    res = validate_cbom(bad_spec)
    assert not res.valid
    assert any("specVersion" in err for err in res.errors)
    assert any("serialNumber" in err for err in res.errors)

    with pytest.raises(ReportError):
        validate_cbom_or_raise(bad_spec)


def test_cbom_from_report_dict_roundtrip(tmp_path: Path) -> None:
    scan = _banking_scan_report()
    doc = cbom_from_report_dict(scan.model_dump(mode="json"), deterministic=True)
    parsed = json.loads(render_cbom_json(doc))
    assert validate_cbom(parsed).valid


def test_cbom_from_migration_report_with_assets_and_legacy() -> None:
    # F-01: MigrationReport with HNDL assessments and inventory summary produces CBOM components
    mig = MigrationReport(
        tool={"name": "pqc-forge", "version": "0.1.0"},
        timestamp="2026-12-05T00:00:00+00:00",
        platform={"os": "Linux"},
        target="/synthetic/core-banking",
        inventory_summary=ScanSummary(by_algorithm={"RSA": 3, "AES-256-GCM": 2}),
        hndl_assessments=[
            HndlAssessment(
                asset_id="hndl-rsa-vulnerable-shor",
                algorithm="RSA",
                current_protection="RSA",
                quantum_vulnerability=QuantumRisk.VULNERABLE_SHOR,
                hndl_exposure=HndlExposure.HIGH,
                confidence=Confidence.HIGH,
                evidence_refs=["bank-rsa-1"],
                rationale="Shor-vulnerable",
            )
        ],
    )
    payload = build_cbom(migration_report=mig, deterministic=True).to_cdx_dict()
    assert validate_cbom(payload).valid
    names = {comp["name"] for comp in payload["components"]}
    assert {"RSA", "AES-256-GCM"} <= names
    prop_values = [p["value"] for p in payload["metadata"]["properties"]]
    assert any("does not retain raw ScanFindings" in val for val in prop_values)

    # Legacy MigrationReport without assets reports explicit limitation
    legacy = MigrationReport(
        tool={"name": "pqc-forge", "version": "0.1.0"},
        timestamp="2026-12-05T00:00:00+00:00",
        platform={"os": "Linux"},
        target="/synthetic/legacy-empty",
    )
    legacy_payload = build_cbom(migration_report=legacy, deterministic=True).to_cdx_dict()
    assert validate_cbom(legacy_payload).valid
    assert legacy_payload["components"] == []
    legacy_props = [p["value"] for p in legacy_payload["metadata"]["properties"]]
    assert any("no cryptographic asset details" in val for val in legacy_props)


def test_cbom_tls_group_classification_and_empty_identifiers() -> None:
    # F-02 + L-04: Classical ECDHE, hybrid combiner, and unknown TLS group handling
    for group, expected_primitive, expected_pqc in (
        ("prime256v1", "key-agree", 0),
        ("X25519MLKEM768", "combiner", 3),
        ("VendorExperimentalGroup", "unknown", None),
    ):
        tls = TlsReport(
            tool={"name": "pqc-forge", "version": "0.1.0"},
            timestamp="2026-12-05T00:00:00+00:00",
            platform={"os": "Linux"},
            target="payments.example-bank.internal",
            port=443,
            authorized=True,
            connected=True,
            tls_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            key_exchange_group=group,
        )
        payload = build_cbom(tls_report=tls, deterministic=True).to_cdx_dict()
        assert validate_cbom(payload).valid
        kex = next(c for c in payload["components"] if c["name"] == group)
        alg_props = kex["cryptoProperties"]["algorithmProperties"]
        assert alg_props["primitive"] == expected_primitive
        assert alg_props.get("nistQuantumSecurityLevel") == expected_pqc

        proto = next(
            c for c in payload["components"] if c["cryptoProperties"]["assetType"] == "protocol"
        )
        suite = proto["cryptoProperties"]["protocolProperties"]["cipherSuites"][0]
        assert "identifiers" not in suite


def test_cbom_validator_checks_internal_and_external_refs() -> None:
    # F-03: Dangling signatureAlgorithmRef, subjectPublicKeyRef, algorithmRef, cipherSuites.algorithms
    base = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:11111111-1111-4111-8111-111111111111",
        "version": 1,
        "metadata": {"timestamp": "2026-12-05T00:00:00Z"},
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "cert:1",
                "name": "bank-cert",
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "signatureAlgorithmRef": "missing:sig",
                        "subjectPublicKeyRef": "missing:pub",
                    },
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "mat:1",
                "name": "bank-key",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {
                        "type": "public-key",
                        "algorithmRef": "missing:alg",
                    },
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "proto:1",
                "name": "bank-tls",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {
                        "type": "tls",
                        "cipherSuites": [
                            {"name": "TLS_AES_256_GCM_SHA384", "algorithms": ["missing:suite-alg"]}
                        ],
                    },
                },
            },
        ],
    }
    res = validate_cbom(base)
    assert not res.valid
    assert len(res.errors) == 4

    # Legitimate external CycloneDX BOM-Link URN is permitted without false positives
    ext_valid = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:11111111-1111-4111-8111-111111111111",
        "version": 1,
        "metadata": {"timestamp": "2026-12-05T00:00:00Z"},
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "cert:1",
                "name": "bank-cert",
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "signatureAlgorithmRef": "urn:cdx:22222222-2222-4222-8222-222222222222/1#alg:rsa",
                    },
                },
            }
        ],
    }
    assert validate_cbom(ext_valid).valid
