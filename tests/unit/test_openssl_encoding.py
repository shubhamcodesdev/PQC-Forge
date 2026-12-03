"""DER conversion helpers used by the external OpenSSL provider."""

from __future__ import annotations

import base64

import pytest

from pqc_forge.providers.openssl_provider import (
    _OIDS,
    _der_oid,
    _der_tlv,
    _pkcs8_to_seed,
    _public_size,
    _raw_to_spki,
    _seed_size,
    _spki_to_raw,
)


def _pem(der: bytes) -> bytes:
    encoded = base64.encodebytes(der).decode("ascii").replace("\n", "")
    return (
        b"-----BEGIN PRIVATE KEY-----\n"
        + encoded.encode("ascii")
        + b"\n-----END PRIVATE KEY-----\n"
    )


def _pkcs8(seed: bytes, parameter_set: str) -> bytes:
    inner = _der_tlv(0x30, _der_tlv(0x04, seed))
    algorithm = _der_tlv(0x30, _der_oid(_OIDS[parameter_set]))
    return _der_tlv(
        0x30,
        _der_tlv(0x02, b"\x00") + algorithm + _der_tlv(0x04, inner),
    )


@pytest.mark.parametrize("parameter_set", sorted(_OIDS))
def test_public_key_round_trip(parameter_set: str) -> None:
    size = _public_size(parameter_set)
    assert size is not None
    raw = bytes(range(256)) * (size // 256) + bytes(size % 256)
    der = _raw_to_spki(raw, parameter_set)
    assert _spki_to_raw(der, size) == raw
    assert _spki_to_raw(der + b"\x00", size) is None
    assert _spki_to_raw(der, size + 1) is None


@pytest.mark.parametrize("parameter_set", sorted(_OIDS))
def test_private_seed_round_trip(parameter_set: str) -> None:
    size = _seed_size(parameter_set)
    assert size is not None
    seed = bytes((index * 7) % 256 for index in range(size))
    pem = _pem(_pkcs8(seed, parameter_set))
    assert _pkcs8_to_seed(pem, size) == seed
    assert _pkcs8_to_seed(pem, size + 1) is None
    assert _pkcs8_to_seed(b"not a pem", size) is None


def test_unknown_parameter_set_cannot_be_encoded() -> None:
    from pqc_forge.errors import UnsupportedCapability

    with pytest.raises(UnsupportedCapability):
        _raw_to_spki(b"\x00" * 32, "ML-KEM-999")
