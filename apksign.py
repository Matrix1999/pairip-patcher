#!/usr/bin/env python3
# PairIP Patcher — on-device PairIP/IdentityCrisis workflow and portable builder
# Copyright (C) 2026-2027 itsnomy and PairIP Patcher contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# This file is part of PairIP Patcher. It is licensed under the GNU AGPL v3
# or later; see LICENSE and NOTICE. AGPL Section 7 terms for bundled Reseam
# and Identity Crisis material apply to that upstream material and are
# reproduced in NOTICE and THIRD_PARTY_NOTICES.md.

"""
apksign.py — pure-Python APK Signature Scheme v2 + v3 signer/verifier.

Signs with the reseam P-256 key (reseam-files/patched.pk8 + patched.der) without
Java/apksigner. Produces the same on-disk layout apksigner builds with
--alignment-preserved true: entries prefix padded to a 4096 boundary, a
4096-multiple APK Signing Block (v2 + v3 + zero padding pair), then CD + EOCD.

Verifier recomputes the chunked content digest, checks the ECDSA signatures
against the certificate's public key, and returns the signer cert SHA-256.
"""

import hashlib
import hmac
import os
import struct
from pathlib import Path

# P-256 curve parameters
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
G = (GX, GY)

ALG_RSA_PKCS1_SHA256 = 0x0103
ALG_ECDSA_SHA256 = 0x0201
RSA_OID_TLV = bytes.fromhex("06092a864886f70d010101")
EC_OID_TLV = bytes.fromhex("06072a8648ce3d0201")
RSA_SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")
V2_BLOCK_ID = 0x7109871A
V3_BLOCK_ID = 0xF05368C0
PADDING_BLOCK_ID = 0x42726577
SIG_BLOCK_MAGIC = b"APK Sig Block 42"


class SignError(Exception):
    pass


# ---------------------------------------------------------------------------
# DER / key / cert parsing
# ---------------------------------------------------------------------------

def _der_tlv(data, pos):
    if pos + 2 > len(data):
        raise SignError("DER truncated")
    tag = data[pos]
    pos += 1
    ln = data[pos]
    pos += 1
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or pos + n > len(data):
            raise SignError("bad DER length")
        ln = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    end = pos + ln
    if end > len(data):
        raise SignError("DER overflow")
    return tag, data[pos:end], end


def _parse_ec_pkcs8(data):
    tag, body, _ = _der_tlv(data, 0)
    if tag != 0x30:
        raise SignError("PKCS8 is not a SEQUENCE")
    pos = 0
    tag, ver, pos = _der_tlv(body, pos)
    if tag != 0x02:
        raise SignError("PKCS8 version missing")
    tag, alg, pos = _der_tlv(body, pos)
    if tag != 0x30:
        raise SignError("PKCS8 alg missing")
    tag, outer_key, pos = _der_tlv(body, pos)
    if tag != 0x04:
        raise SignError("PKCS8 key is not an OCTET STRING")
    # SEC1 ECPrivateKey inside
    tag, inner, _ = _der_tlv(outer_key, 0)
    if tag != 0x30:
        raise SignError("EC private key is not a SEQUENCE")
    pos = 0
    tag, ver, pos = _der_tlv(inner, pos)
    tag, dbytes, pos = _der_tlv(inner, pos)
    if tag != 0x04 or len(dbytes) > 32:
        raise SignError("EC private key scalar missing")
    d = int.from_bytes(dbytes, "big")
    if not (1 <= d < N):
        raise SignError("EC private key out of range")
    return d


def _parse_rsa_pkcs8(data):
    tag, body, _ = _der_tlv(data, 0)
    if tag != 0x30:
        raise SignError("PKCS8 is not a SEQUENCE")
    pos = 0
    tag, _version, pos = _der_tlv(body, pos)
    if tag != 0x02:
        raise SignError("PKCS8 version missing")
    tag, alg, pos = _der_tlv(body, pos)
    if tag != 0x30 or not alg.startswith(RSA_OID_TLV):
        raise SignError("PKCS8 RSA algorithm missing")
    tag, key_octets, pos = _der_tlv(body, pos)
    if tag != 0x04:
        raise SignError("PKCS8 key is not an OCTET STRING")
    tag, rsa_key, _ = _der_tlv(key_octets, 0)
    if tag != 0x30:
        raise SignError("RSA private key is not a SEQUENCE")
    rp = 0
    integers = []
    while rp < len(rsa_key) and len(integers) < 4:
        itag, ival, rp = _der_tlv(rsa_key, rp)
        if itag != 0x02:
            raise SignError("RSA private key integer missing")
        integers.append(int.from_bytes(ival, "big"))
    if len(integers) < 4:
        raise SignError("RSA private key is truncated")
    _version, n, e, d = integers[:4]
    if n <= 0 or e <= 1 or d <= 0:
        raise SignError("RSA private key out of range")
    return {"key_type": "rsa", "n": n, "e": e, "d": d}


def _parse_pkcs8_private_key(data):
    # Peek at the AlgorithmIdentifier so EC and RSA share the PKCS#8 wrapper.
    try:
        tag, body, _ = _der_tlv(data, 0)
        if tag != 0x30:
            raise SignError("PKCS8 is not a SEQUENCE")
        pos = 0
        tag, _version, pos = _der_tlv(body, pos)
        tag, alg, pos = _der_tlv(body, pos)
        if tag != 0x30:
            raise SignError("PKCS8 algorithm missing")
        if alg.startswith(RSA_OID_TLV):
            return _parse_rsa_pkcs8(data)
        if alg.startswith(EC_OID_TLV):
            return {"key_type": "ec", "d": _parse_ec_pkcs8(data)}
        raise SignError("unsupported private key algorithm (need EC P-256 or RSA)")
    except SignError:
        raise
    except Exception as e:
        raise SignError(f"malformed PKCS8 private key: {e}")


def _parse_cert(data):
    tag, cert_body, _ = _der_tlv(data, 0)
    if tag != 0x30:
        raise SignError("certificate is not a SEQUENCE")
    pos = 0
    tbs_tag, tbs, _ = _der_tlv(cert_body, pos)
    if tbs_tag != 0x30:
        raise SignError("TBSCertificate missing")
    p = 0
    tag, val, p = _der_tlv(tbs, p)
    if tag == 0xA0:  # optional version
        tag, val, p = _der_tlv(tbs, p)
    # serial
    if tag != 0x02:
        raise SignError("cert serial missing")
    for _ in range(3):  # signature alg, issuer, validity
        tag, val, p = _der_tlv(tbs, p)
        if tag not in (0x30, 0x02):
            raise SignError("unexpected cert field")
    tag, subject, p = _der_tlv(tbs, p)  # subject
    if tag != 0x30:
        raise SignError("cert subject missing")
    spki_start = p
    tag, spki, p = _der_tlv(tbs, p)
    if tag != 0x30:
        raise SignError("cert SPKI missing")
    spki_raw = tbs[spki_start:p]
    # SPKI = SEQUENCE { alg SEQUENCE, BIT STRING }
    q = 0
    t, alg, q = _der_tlv(spki, q)
    if t != 0x30:
        raise SignError("SPKI alg missing")
    t, bitstr, q = _der_tlv(spki, q)
    if t != 0x03 or len(bitstr) < 2 or bitstr[0] != 0:
        raise SignError("SPKI bit string malformed")
    public_key_der = bitstr[1:]

    if alg.startswith(RSA_OID_TLV):
        t, rsa_pub, _ = _der_tlv(public_key_der, 0)
        if t != 0x30:
            raise SignError("RSA public key is not a SEQUENCE")
        rp = 0
        t, n_bytes, rp = _der_tlv(rsa_pub, rp)
        if t != 0x02:
            raise SignError("RSA modulus missing")
        t, e_bytes, rp = _der_tlv(rsa_pub, rp)
        if t != 0x02:
            raise SignError("RSA exponent missing")
        n = int.from_bytes(n_bytes, "big")
        e = int.from_bytes(e_bytes, "big")
        if n <= 0 or e <= 1:
            raise SignError("RSA public key out of range")
        return {
            "cert_der": data,
            "spki": spki_raw,
            "key_type": "rsa",
            "pub": (n, e),
        }

    if not alg.startswith(EC_OID_TLV):
        raise SignError("unsupported public key algorithm (need EC P-256 or RSA)")

    point = public_key_der
    if len(point) == 65 and point[0] == 0x04:
        qx = int.from_bytes(point[1:33], "big")
        qy = int.from_bytes(point[33:65], "big")
    elif len(point) == 33 and point[0] in (0x02, 0x03):
        qx = int.from_bytes(point[1:33], "big")
        y2 = (pow(qx, 3, P) + A * qx + B) % P
        qy = pow(y2, (P + 1) // 4, P)
        if (qy & 1) != (point[0] & 1):
            qy = P - qy
    else:
        raise SignError("unsupported EC public key encoding")
    return {
        "cert_der": data,
        "spki": spki_raw,
        "key_type": "ec",
        "pub": (qx, qy),
    }


def load_key(key_path, cert_path):
    key_data = Path(key_path).read_bytes()
    cert_data = Path(cert_path).read_bytes()
    priv = _parse_pkcs8_private_key(key_data)
    cinfo = _parse_cert(cert_data)
    if priv["key_type"] != cinfo["key_type"]:
        raise SignError(
            f"private key type {priv['key_type']} does not match certificate {cinfo['key_type']}"
        )
    if priv["key_type"] == "ec":
        # confirm private scalar matches certificate public point
        px, py = _ec_mul(priv["d"], G)
        if (px, py) != cinfo["pub"]:
            raise SignError("private key does not match certificate public key")
        cinfo["priv"] = priv["d"]
    else:
        n, e = cinfo["pub"]
        if priv["n"] != n or priv["e"] != e:
            raise SignError("RSA private key does not match certificate public key")
        # Cheap RSA consistency check: m^ed == m mod n.
        if pow(pow(0x123456789ABCDEF, e, n), priv["d"], n) != 0x123456789ABCDEF % n:
            raise SignError("RSA private key failed consistency check")
        cinfo["priv"] = priv["d"]
    cinfo["cert_sha256"] = hashlib.sha256(cert_data).hexdigest()
    return cinfo


# ---------------------------------------------------------------------------
# ECDSA P-256
# ---------------------------------------------------------------------------

def _ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 + A) * pow(2 * y1, P - 2, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, P - 2, P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def _ec_mul(k, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _ec_add(result, addend)
        addend = _ec_add(addend, addend)
        k >>= 1
    return result


def _rfc6979_k(priv, digest):
    x = priv.to_bytes(32, "big")
    h1 = digest
    z = int.from_bytes(h1, "big") % N
    h1o = z.to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1o, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1o, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def _der_int(n):
    b = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def ecdsa_sign(priv, message):
    digest = hashlib.sha256(message).digest()
    z = int.from_bytes(digest, "big") % N
    k = _rfc6979_k(priv, digest)
    r = _ec_mul(k, G)[0] % N
    if r == 0:
        raise SignError("ECDSA r=0")
    s = (pow(k, N - 2, N) * (z + r * priv)) % N
    if s == 0:
        raise SignError("ECDSA s=0")
    if s > N // 2:
        s = N - s
    body = _der_int(r) + _der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def _der_int_parse(data, pos):
    tag, val, end = _der_tlv(data, pos)
    if tag != 0x02:
        raise SignError("DER signature integer missing")
    return int.from_bytes(val, "big"), end


def ecdsa_verify(pub, message, der_sig):
    digest = hashlib.sha256(message).digest()
    z = int.from_bytes(digest, "big") % N
    tag, body, _ = _der_tlv(der_sig, 0)
    if tag != 0x30:
        raise SignError("ECDSA signature is not a SEQUENCE")
    r, p = _der_int_parse(body, 0)
    s, p = _der_int_parse(body, p)
    if not (1 <= r < N and 1 <= s < N):
        return False
    w = pow(s, N - 2, N)
    u1 = z * w % N
    u2 = r * w % N
    pt = _ec_add(_ec_mul(u1, G), _ec_mul(u2, pub))
    if pt is None:
        return False
    return pt[0] % N == r


def rsa_pkcs1_sign(d, n, message):
    digest = hashlib.sha256(message).digest()
    t = RSA_SHA256_DIGEST_INFO + digest
    k = (n.bit_length() + 7) // 8
    pad_len = k - len(t) - 3
    if pad_len < 8:
        raise SignError("RSA modulus too short for PKCS#1 v1.5 SHA-256")
    em = b"\x00\x01" + (b"\xff" * pad_len) + b"\x00" + t
    signature = pow(int.from_bytes(em, "big"), d, n)
    return signature.to_bytes(k, "big")


def rsa_pkcs1_verify(n, e, message, signature):
    k = (n.bit_length() + 7) // 8
    if len(signature) != k or not (0 < int.from_bytes(signature, "big") < n):
        return False
    digest = hashlib.sha256(message).digest()
    t = RSA_SHA256_DIGEST_INFO + digest
    pad_len = k - len(t) - 3
    if pad_len < 8:
        return False
    expected = b"\x00\x01" + (b"\xff" * pad_len) + b"\x00" + t
    recovered = pow(int.from_bytes(signature, "big"), e, n).to_bytes(k, "big")
    return hmac.compare_digest(recovered, expected)


# ---------------------------------------------------------------------------
# APK digest + signing block
# ---------------------------------------------------------------------------

def _chunked_digest(sections):
    chunks = []
    for sec in sections:
        mv = memoryview(sec)
        for off in range(0, len(mv), 1024 * 1024):
            c = mv[off:off + 1024 * 1024]
            chunks.append(hashlib.sha256(b"\xa5" + struct.pack("<I", len(c)) + c).digest())
    return hashlib.sha256(b"\x5a" + struct.pack("<I", len(chunks)) + b"".join(chunks)).digest()


def _lp(b):
    return struct.pack("<I", len(b)) + b


def _parse_eocd(data):
    idx = data.rfind(b"PK\x05\x06")
    if idx < 0 or idx + 22 > len(data):
        raise SignError("EOCD not found")
    sig, disk, cd_disk, n_disk, n_total, cd_size, cd_offset, comment_len = struct.unpack_from(
        "<4sHHHHIIH", data, idx
    )
    if sig != b"PK\x05\x06" or disk != 0 or cd_disk != 0:
        raise SignError("unsupported zip layout")
    if idx + 22 + comment_len != len(data):
        raise SignError("trailing bytes after EOCD")
    if cd_offset + cd_size > len(data):
        raise SignError("central directory out of range")
    return {
        "eocd_offset": idx,
        "entries": n_total,
        "cd_size": cd_size,
        "cd_offset": cd_offset,
        "eocd": bytes(data[idx:]),
    }


def _make_signer_blocks(digest, keyinfo, min_sdk, max_sdk):
    if keyinfo.get("key_type") == "rsa":
        alg_id = ALG_RSA_PKCS1_SHA256
        _n, _e = keyinfo["pub"]

        def sign_message(message):
            return rsa_pkcs1_sign(keyinfo["priv"], _n, message)
    else:
        alg_id = ALG_ECDSA_SHA256

        def sign_message(message):
            return ecdsa_sign(keyinfo["priv"], message)

    alg_bytes = struct.pack("<I", alg_id)
    cert_der = keyinfo["cert_der"]
    spki = keyinfo["spki"]
    digests_seq = _lp(_lp(alg_bytes + _lp(digest)))
    certs_seq = _lp(_lp(cert_der))
    attrs_seq = _lp(b"")

    v2_sd = digests_seq + certs_seq + attrs_seq
    v2_sig = sign_message(v2_sd)
    v2_signer = _lp(v2_sd) + _lp(_lp(alg_bytes + _lp(v2_sig))) + _lp(spki)
    v2_block = _lp(_lp(v2_signer))

    v3_sd = digests_seq + certs_seq + struct.pack("<II", min_sdk, max_sdk) + attrs_seq
    v3_sig = sign_message(v3_sd)
    v3_signer = (
        _lp(v3_sd)
        + struct.pack("<II", min_sdk, max_sdk)
        + _lp(_lp(alg_bytes + _lp(v3_sig)))
        + _lp(spki)
    )
    v3_block = _lp(_lp(v3_signer))
    return v2_block, v3_block


def _pack_pair(block_id, value):
    return struct.pack("<QI", 4 + len(value), block_id) + value


def _build_signing_block(pairs):
    body = b"".join(pairs)
    base_len = 8 + len(body) + 8 + 16
    total = ((base_len + 12 + 4095) // 4096) * 4096
    pad_value_len = total - base_len - 12
    if pad_value_len < 0:
        total += 4096
        pad_value_len = total - base_len - 12
    if pad_value_len > 0:
        pad_pair = _pack_pair(PADDING_BLOCK_ID, b"\x00" * pad_value_len)
        body += pad_pair
    size_field = total - 8
    block = struct.pack("<Q", size_field) + body + struct.pack("<Q", size_field) + SIG_BLOCK_MAGIC
    if len(block) != total:
        raise SignError("internal signing block size mismatch")
    return block


def sign_apk_bytes(unsigned_apk, keyinfo, min_sdk=28, max_sdk=0x7FFFFFFF):
    data = bytes(unsigned_apk)
    eocd = _parse_eocd(data)
    cd_offset = eocd["cd_offset"]
    cd_size = eocd["cd_size"]
    eocd_off = eocd["eocd_offset"]
    if cd_offset + cd_size != eocd_off:
        raise SignError("gap between central directory and EOCD is not supported")

    pad_len = (-cd_offset) % 4096
    entries_sec = data[:cd_offset] + b"\x00" * pad_len
    block_start = len(entries_sec)
    cd_bytes = data[cd_offset:cd_offset + cd_size]
    eocd_digest = bytearray(eocd["eocd"])
    struct.pack_into("<I", eocd_digest, 16, block_start)

    digest = _chunked_digest([entries_sec, cd_bytes, bytes(eocd_digest)])
    v2_block, v3_block = _make_signer_blocks(digest, keyinfo, min_sdk, max_sdk)
    signing_block = _build_signing_block([
        _pack_pair(V2_BLOCK_ID, v2_block),
        _pack_pair(V3_BLOCK_ID, v3_block),
    ])

    new_cd_offset = block_start + len(signing_block)
    eocd_out = bytearray(eocd["eocd"])
    struct.pack_into("<I", eocd_out, 16, new_cd_offset)
    out = entries_sec + signing_block + cd_bytes + bytes(eocd_out)
    return out, entries_sec[:cd_offset]


def sign_apk_file(src_path, dst_path, key_path, cert_path, min_sdk=28, max_sdk=0x7FFFFFFF):
    keyinfo = load_key(key_path, cert_path)
    data = Path(src_path).read_bytes()
    signed, _prefix = sign_apk_bytes(data, keyinfo, min_sdk=min_sdk, max_sdk=max_sdk)
    dst = Path(dst_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(dst.name + ".tmp")
    tmp.write_bytes(signed)
    os.replace(tmp, dst)
    return keyinfo["cert_sha256"]


def _read_lp(buf, pos):
    if pos + 4 > len(buf):
        raise SignError("length prefix truncated")
    ln = struct.unpack_from("<I", buf, pos)[0]
    pos += 4
    if pos + ln > len(buf):
        raise SignError("length-prefixed field overruns buffer")
    return buf[pos:pos + ln], pos + ln


def _split_signers(block_value):
    signers_seq, _ = _read_lp(block_value, 0)
    pos = 0
    signers = []
    if signers_seq == b"":
        raise SignError("empty signer list")
    while pos < len(signers_seq):
        signer, pos = _read_lp(signers_seq, pos)
        signers.append(signer)
    return signers


def _verify_scheme_block(block_value, scheme, digest, keyinfo=None, check_key=True):
    signers = _split_signers(block_value)
    verified = []
    for signer in signers:
        sd, pos = _read_lp(signer, 0)
        if scheme == 2:
            sigs_seq, pos = _read_lp(signer, pos)
            pub_raw, pos = _read_lp(signer, pos)
            if pos != len(signer):
                raise SignError("v2 signer has trailing bytes")
        else:
            if pos + 8 > len(signer):
                raise SignError("v3 signer min/max sdk missing")
            pos += 8
            sigs_seq, pos = _read_lp(signer, pos)
            pub_raw, pos = _read_lp(signer, pos)
            if pos != len(signer):
                raise SignError("v3 signer has trailing bytes")

        q = 0
        digests_field, q = _read_lp(sd, q)
        certs_field, q = _read_lp(sd, q)
        if scheme == 3:
            if q + 8 > len(sd):
                raise SignError("v3 signed data min/max sdk missing")
            q += 8
        attrs_field, q = _read_lp(sd, q)
        # v2 signed data produced by apksigner may carry a trailing empty field
        if any(sd[q:]):
            raise SignError("signed data has unexpected trailing bytes")

        # digest entry for ECDSA-SHA256: sequence of lp(alg + lp(digest))
        dp = 0
        found_digest = None
        while dp < len(digests_field):
            entry, dp = _read_lp(digests_field, dp)
            if len(entry) < 8:
                raise SignError("digest entry truncated")
            alg = struct.unpack_from("<I", entry, 0)[0]
            dig, ep = _read_lp(entry, 4)
            if ep != len(entry):
                raise SignError("digest entry has trailing bytes")
            if alg in (ALG_ECDSA_SHA256, ALG_RSA_PKCS1_SHA256):
                found_digest = dig
        if found_digest is None:
            raise SignError("signer has no supported SHA-256 digest")
        if found_digest != digest:
            raise SignError(f"v{scheme} content digest mismatch")

        # certificate: sequence of lp(cert)
        cert0, cp = _read_lp(certs_field, 0)
        if cp != len(certs_field):
            raise SignError("multiple signer certificates are not supported by this verifier")
        cert_sha = hashlib.sha256(cert0).hexdigest()
        if keyinfo is not None and cert_sha != keyinfo["cert_sha256"]:
            raise SignError(f"v{scheme} signer certificate mismatch")
        cinfo = _parse_cert(cert0)
        if pub_raw != cinfo["spki"]:
            raise SignError(f"v{scheme} signer public key does not match certificate")

        # signatures: sequence of lp(alg + lp(signature))
        sp = 0
        sig_ok = False
        while sp < len(sigs_seq):
            entry, sp = _read_lp(sigs_seq, sp)
            if len(entry) < 8:
                raise SignError("signature entry truncated")
            alg = struct.unpack_from("<I", entry, 0)[0]
            sig, ep = _read_lp(entry, 4)
            if ep != len(entry):
                raise SignError("signature entry has trailing bytes")
            if alg == ALG_ECDSA_SHA256:
                if cinfo.get("key_type") != "ec":
                    raise SignError(f"v{scheme} EC signature does not match certificate key")
                if ecdsa_verify(cinfo["pub"], sd, sig):
                    sig_ok = True
                else:
                    raise SignError(f"v{scheme} ECDSA signature verification failed")
            elif alg == ALG_RSA_PKCS1_SHA256:
                if cinfo.get("key_type") != "rsa":
                    raise SignError(f"v{scheme} RSA signature does not match certificate key")
                n, e = cinfo["pub"]
                if rsa_pkcs1_verify(n, e, sd, sig):
                    sig_ok = True
                else:
                    raise SignError(f"v{scheme} RSA signature verification failed")
        if not sig_ok:
            raise SignError(f"v{scheme} has no supported SHA-256 signature")
        verified.append(cert_sha)
    return verified


def verify_apk(path_or_bytes, expected_cert_sha256=None):
    data = path_or_bytes if isinstance(path_or_bytes, (bytes, bytearray)) else Path(path_or_bytes).read_bytes()
    data = bytes(data)
    eocd = _parse_eocd(data)
    cd_offset = eocd["cd_offset"]
    cd_size = eocd["cd_size"]
    if cd_offset + cd_size != eocd["eocd_offset"]:
        raise SignError("gap between central directory and EOCD")
    if cd_offset < 32 or data[cd_offset - 16:cd_offset] != SIG_BLOCK_MAGIC:
        raise SignError("APK Signing Block magic missing")
    size2 = struct.unpack_from("<Q", data, cd_offset - 24)[0]
    block_start = cd_offset - size2 - 8
    if block_start < 0 or block_start + 8 > cd_offset:
        raise SignError("APK Signing Block size invalid")
    size1 = struct.unpack_from("<Q", data, block_start)[0]
    if size1 != size2:
        raise SignError("APK Signing Block size fields differ")
    if block_start + size1 + 8 != cd_offset:
        raise SignError("APK Signing Block length mismatch")

    pairs = {}
    p = block_start + 8
    end = cd_offset - 24
    while p < end:
        if p + 12 > end:
            raise SignError("signing block pair truncated")
        plen, pid = struct.unpack_from("<QI", data, p)
        p += 12
        if plen < 4 or p + plen - 4 > end:
            raise SignError("signing block pair length invalid")
        pairs[pid] = data[p:p + plen - 4]
        p += plen - 4
    if p != end:
        raise SignError("signing block has trailing bytes")

    entries_sec = data[:block_start]
    cd_bytes = data[cd_offset:cd_offset + cd_size]
    eocd_digest = bytearray(eocd["eocd"])
    struct.pack_into("<I", eocd_digest, 16, block_start)
    digest = _chunked_digest([entries_sec, cd_bytes, bytes(eocd_digest)])

    result = {"schemes": [], "certs": set(), "block_start": block_start, "digest": digest.hex()}
    for pid, scheme in ((V2_BLOCK_ID, 2), (V3_BLOCK_ID, 3)):
        if pid in pairs:
            certs = _verify_scheme_block(pairs[pid], scheme, digest)
            result["schemes"].append(f"v{scheme}")
            result["certs"].update(certs)
    if not result["schemes"]:
        raise SignError("no v2/v3 signature block found")
    if len(result["certs"]) != 1:
        raise SignError(f"unexpected signer cert set: {sorted(result['certs'])}")
    cert_sha = next(iter(result["certs"]))
    if expected_cert_sha256 is not None and cert_sha != expected_cert_sha256:
        raise SignError(f"signer cert mismatch: {cert_sha} != {expected_cert_sha256}")
    result["cert_sha256"] = cert_sha
    result["cert_sha256_list"] = [cert_sha]
    return result


def cert_sha256(path):
    return verify_apk(path)["cert_sha256"]


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description="Pure-Python APK v2/v3 signer/verifier")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sign")
    s.add_argument("input")
    s.add_argument("output")
    s.add_argument("--key", required=True)
    s.add_argument("--cert", required=True)
    s.add_argument("--min-sdk", type=int, default=28)
    v = sub.add_parser("verify")
    v.add_argument("apk")
    v.add_argument("--cert-sha256")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "sign":
            sha = sign_apk_file(a.input, a.output, a.key, a.cert, min_sdk=a.min_sdk)
            print(f"signed: {a.output} signer={sha}")
        else:
            res = verify_apk(a.apk, a.cert_sha256)
            print(f"verified: schemes={','.join(res['schemes'])} cert={res['cert_sha256']} digest={res['digest']}")
        return 0
    except SignError as e:
        print(f"ERROR: {e}")
        return 1


if __name__ == "__main__":
    import sys
    sys.exit(main(sys.argv[1:]))
