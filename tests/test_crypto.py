from __future__ import annotations

import pytest
from cryptography.exceptions import InvalidTag

from src.crypto import (
    ENTRY_AAD_PREFIX,
    INDEX_MAC_DOMAIN,
    KDF_SALT_BYTES,
    KEY_BYTES,
    NONCE_BYTES,
    VERIFIER_AAD,
    VERIFIER_PLAINTEXT,
    KdfParams,
    aead_decrypt,
    aead_encrypt,
    compute_index_mac,
    derive_master_key,
    derive_subkeys,
    entry_aad,
    generate_nonce,
    generate_salt,
    verify_index_mac,
    wipe_bytes,
)


def test_generate_salt_and_nonce_use_expected_sizes_and_are_random():
    salts = {generate_salt() for _ in range(50)}
    nonces = {generate_nonce() for _ in range(50)}
    assert all(len(value) == KDF_SALT_BYTES for value in salts)
    assert all(len(value) == NONCE_BYTES for value in nonces)
    assert len(salts) == 50
    assert len(nonces) == 50


def test_kdf_params_validation():
    KdfParams().validate()
    for bad in (
        KdfParams(n=2**10),
        KdfParams(n=2**15 + 1),
        KdfParams(n=2**20),
        KdfParams(r=0),
        KdfParams(r=99),
        KdfParams(p=0),
        KdfParams(p=99),
    ):
        with pytest.raises(ValueError):
            bad.validate()


def test_derive_master_key_is_deterministic_and_salted(fast_kdf):
    salt_a = b"\x01" * KDF_SALT_BYTES
    salt_b = b"\x02" * KDF_SALT_BYTES

    key_1 = derive_master_key("mot de passe maître", salt_a, fast_kdf)
    key_2 = derive_master_key("mot de passe maître", salt_a, fast_kdf)
    key_other_salt = derive_master_key("mot de passe maître", salt_b, fast_kdf)
    key_other_password = derive_master_key("autre mot de passe", salt_a, fast_kdf)

    assert isinstance(key_1, bytearray)
    assert len(key_1) == KEY_BYTES
    assert key_1 == key_2
    assert key_1 != key_other_salt
    assert key_1 != key_other_password


def test_derive_master_key_rejects_bad_inputs(fast_kdf):
    with pytest.raises(TypeError):
        derive_master_key(b"bytes", b"\x00" * KDF_SALT_BYTES, fast_kdf)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        derive_master_key("password", b"short", fast_kdf)


def test_derive_subkeys_are_distinct_from_each_other_and_master(fast_kdf):
    master = derive_master_key("mot de passe maître", b"\x03" * KDF_SALT_BYTES, fast_kdf)
    enc, mac = derive_subkeys(master)
    assert isinstance(enc, bytearray) and isinstance(mac, bytearray)
    assert len(enc) == KEY_BYTES and len(mac) == KEY_BYTES
    assert bytes(enc) != bytes(mac)
    assert bytes(enc) != bytes(master)
    assert bytes(mac) != bytes(master)

    # La dérivation HKDF est déterministe.
    enc2, mac2 = derive_subkeys(master)
    assert enc == enc2 and mac == mac2


def test_aead_roundtrip_with_aad():
    key = b"\x11" * KEY_BYTES
    nonce, ciphertext = aead_encrypt(key, b"secret", VERIFIER_AAD)
    assert len(nonce) == NONCE_BYTES
    assert b"secret" not in ciphertext
    assert aead_decrypt(key, nonce, ciphertext, VERIFIER_AAD) == b"secret"


def test_aead_rejects_wrong_aad_key_and_tampering():
    key = b"\x22" * KEY_BYTES
    nonce, ciphertext = aead_encrypt(key, b"donnees sensibles", b"aad-1")

    with pytest.raises(InvalidTag):
        aead_decrypt(key, nonce, ciphertext, b"aad-2")
    with pytest.raises(InvalidTag):
        aead_decrypt(b"\x33" * KEY_BYTES, nonce, ciphertext, b"aad-1")

    tampered = bytearray(ciphertext)
    tampered[-1] ^= 0x01
    with pytest.raises(InvalidTag):
        aead_decrypt(key, nonce, bytes(tampered), b"aad-1")

    other_nonce = bytes([nonce[0] ^ 0xFF]) + nonce[1:]
    with pytest.raises(InvalidTag):
        aead_decrypt(key, other_nonce, ciphertext, b"aad-1")


def test_aead_uses_fresh_nonce_by_default():
    key = b"\x44" * KEY_BYTES
    nonce_1, ct_1 = aead_encrypt(key, b"same plaintext", b"aad")
    nonce_2, ct_2 = aead_encrypt(key, b"same plaintext", b"aad")
    assert nonce_1 != nonce_2
    assert ct_1 != ct_2


def test_entry_aad_binds_entry_id():
    assert entry_aad("abc") == ENTRY_AAD_PREFIX + b"abc"
    key = b"\x55" * KEY_BYTES
    nonce, ct = aead_encrypt(key, b"payload", entry_aad("entry-1"))
    with pytest.raises(InvalidTag):
        aead_decrypt(key, nonce, ct, entry_aad("entry-2"))


def test_index_mac_is_order_independent_and_sensitive():
    mac_key = b"\x66" * KEY_BYTES
    row_a = ("id-a", b"nonce-a", b"cipher-a", "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00")
    row_b = ("id-b", b"nonce-b", b"cipher-b", "2026-01-02T00:00:00+00:00", "2026-01-02T00:00:00+00:00")

    mac_1 = compute_index_mac(mac_key, [row_a, row_b])
    mac_2 = compute_index_mac(mac_key, [row_b, row_a])
    assert mac_1 == mac_2
    assert len(mac_1) == 64
    assert verify_index_mac(mac_key, [row_b, row_a], mac_1)
    assert verify_index_mac(mac_key, [row_a, row_b], mac_1.upper())
    assert not verify_index_mac(mac_key, [row_a, row_b], mac_1[:-1] + ("0" if mac_1[-1] != "0" else "1"))

    # Chaque champ compte : nonce, chiffré, horodatages, identifiant.
    for index in range(5):
        modified = list(row_a)
        modified[index] = modified[index] + b"x" if isinstance(modified[index], bytes) else str(modified[index]) + "x"
        assert compute_index_mac(mac_key, [tuple(modified), row_b]) != mac_1

    # Une autre clé MAC donne une empreinte différente.
    assert compute_index_mac(b"\x77" * KEY_BYTES, [row_a, row_b]) != mac_1

    # Suppression / ajout de ligne Change l'empreinte.
    assert compute_index_mac(mac_key, [row_a]) != mac_1
    assert not verify_index_mac(mac_key, [row_a], mac_1)
    assert not verify_index_mac(mac_key, [row_a, row_b], None)
    assert not verify_index_mac(mac_key, [row_a, row_b], "not-hex")


def test_index_mac_empty_rows_and_domain_separation():
    mac_key = b"\x88" * KEY_BYTES
    empty = compute_index_mac(mac_key, [])
    assert len(empty) == 64
    assert verify_index_mac(mac_key, [], empty)
    assert empty != compute_index_mac(mac_key, [("id", b"", b"", "", "")])
    assert INDEX_MAC_DOMAIN.startswith(b"hide-and-keep")


def test_wipe_bytes_zeroes_buffer_and_handles_none():
    buffer = bytearray(b"secret-key-material")
    wipe_bytes(buffer)
    assert buffer == bytearray(len(buffer))
    wipe_bytes(None)
