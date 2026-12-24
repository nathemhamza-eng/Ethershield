from __future__ import annotations

import base64

import pytest

from src.totp import (
    TotpConfig,
    format_code,
    hotp,
    normalize_totp,
    parse_totp,
    seconds_remaining,
    totp_code,
)

RFC_SECRET_SHA1 = b"12345678901234567890"
RFC_SECRET_SHA256 = b"12345678901234567890123456789012"
RFC_SECRET_SHA512 = b"1234567890" * 6 + b"1234"


def _b32(secret: bytes) -> str:
    return base64.b32encode(secret).decode().rstrip("=")


def test_hotp_rfc4226_vectors():
    expected = ["755224", "287082", "359152", "969429", "338314"]
    assert [hotp(RFC_SECRET_SHA1, counter) for counter in range(5)] == expected


@pytest.mark.parametrize(
    ("timestamp", "code"),
    [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
     (1234567890, "89005924"), (2000000000, "69279037")],
)
def test_totp_rfc6238_sha1_vectors(timestamp, code):
    config = TotpConfig(secret=RFC_SECRET_SHA1, digits=8)
    assert totp_code(config, at=timestamp) == code


def test_totp_rfc6238_sha256_and_sha512_vectors():
    sha256 = TotpConfig(secret=RFC_SECRET_SHA256, digits=8, algorithm="SHA256")
    sha512 = TotpConfig(secret=RFC_SECRET_SHA512, digits=8, algorithm="SHA512")
    assert totp_code(sha256, at=59) == "46119246"
    assert totp_code(sha512, at=59) == "90693936"


def test_parse_base32_secret_tolerates_spaces_case_and_padding():
    secret = _b32(RFC_SECRET_SHA1)
    spaced = " ".join(secret[i : i + 4] for i in range(0, len(secret), 4)).lower()
    config = parse_totp(spaced)
    assert config.secret == RFC_SECRET_SHA1
    assert config.digits == 6 and config.period == 30
    assert normalize_totp(spaced) == secret
    assert normalize_totp("") == ""
    assert normalize_totp(None) == ""


def test_parse_otpauth_uri():
    uri = (
        f"otpauth://totp/GitHub:alice%40example.com?secret={_b32(RFC_SECRET_SHA1)}"
        "&issuer=GitHub&digits=8&period=60&algorithm=SHA256"
    )
    config = parse_totp(uri)
    assert config.secret == RFC_SECRET_SHA1
    assert (config.digits, config.period, config.algorithm) == (8, 60, "SHA256")
    assert config.issuer == "GitHub"
    assert config.account == "alice@example.com"
    assert normalize_totp(uri) == uri
    assert "secret='***'" in repr(config)


@pytest.mark.parametrize(
    "value",
    [
        "pas-du-base32!",
        "ABCD",  # trop court
        "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
        "otpauth://totp/x?issuer=a",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=9",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=1",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
    ],
)
def test_invalid_values_are_rejected(value):
    with pytest.raises(ValueError):
        parse_totp(value)


def test_seconds_remaining_and_format():
    config = TotpConfig(secret=RFC_SECRET_SHA1)
    assert seconds_remaining(config, at=0) == 30
    assert seconds_remaining(config, at=29.9) == 1
    assert seconds_remaining(config, at=45) == 15
    assert format_code("123456") == "123 456"
    assert format_code("12345678") == "1234 5678"
