"""Minimal SNMPv2c GET client (standard library only)."""
import socket
import secrets

SYS_DESCR = "1.3.6.1.2.1.1.1.0"
SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
SYS_NAME = "1.3.6.1.2.1.1.5.0"
SYSTEM_OIDS = [SYS_DESCR, SYS_OBJECT_ID, SYS_UPTIME, SYS_NAME]


def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, value):
    return bytes([tag]) + _len(len(value)) + value


def _int(n):
    b = n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True)
    return _tlv(0x02, b)


def _oid(oid):
    parts = [int(p) for p in oid.strip(".").split(".")]
    body = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        enc = [p & 0x7F]
        p >>= 7
        while p:
            enc.insert(0, 0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(enc)
    return _tlv(0x06, body)


def encode_get(community, oids, request_id):
    varbinds = b"".join(_tlv(0x30, _oid(o) + b"\x05\x00") for o in oids)
    pdu = _tlv(0xA0, _int(request_id) + _int(0) + _int(0) + _tlv(0x30, varbinds))
    return _tlv(0x30, _int(1) + _tlv(0x04, community.encode()) + pdu)


def _read(data, i):
    tag = data[i]
    n = data[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(data[i:i + k], "big")
        i += k
    return tag, data[i:i + n], i + n


def _decode_oid(b):
    parts = [b[0] // 40, b[0] % 40]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def _value(tag, b):
    if tag == 0x04:
        return b.decode("utf-8", "replace")
    if tag == 0x06:
        return _decode_oid(b)
    if tag in (0x02, 0x41, 0x42, 0x43, 0x46):
        return int.from_bytes(b, "big", signed=(tag == 0x02))
    if tag == 0x40:
        return ".".join(str(x) for x in b)
    return None  # NULL, noSuchObject, noSuchInstance, endOfMibView


def decode_response(data, request_id=None):
    _, msg, _ = _read(data, 0)
    i = 0
    _, _, i = _read(msg, i)          # version
    _, _, i = _read(msg, i)          # community
    tag, pdu, _ = _read(msg, i)
    if tag != 0xA2:
        raise ValueError("not a GetResponse")
    j = 0
    _, rid, j = _read(pdu, j)
    if request_id is not None and int.from_bytes(rid, "big", signed=True) != request_id:
        raise ValueError("request id mismatch")
    _, err, j = _read(pdu, j)
    _, _, j = _read(pdu, j)
    if int.from_bytes(err, "big"):
        raise ValueError(f"SNMP error-status {int.from_bytes(err, 'big')}")
    _, vbl, _ = _read(pdu, j)
    out, k = {}, 0
    while k < len(vbl):
        _, vb, k = _read(vbl, k)
        _, oid, m = _read(vb, 0)
        vtag, val, _ = _read(vb, m)
        out[_decode_oid(oid)] = _value(vtag, val)
    return out


def get(host, community, oids=SYSTEM_OIDS, timeout=1.0, retries=1, port=161):
    """Return {oid: value} or None if there was no (valid) answer."""
    rid = secrets.randbelow(2**31 - 1)
    packet = encode_get(community, oids, rid)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        for _ in range(retries + 1):
            try:
                s.sendto(packet, (host, port))
                data, _ = s.recvfrom(65535)
                return decode_response(data, rid)
            except (socket.timeout, OSError, ValueError, IndexError):
                continue
    return None
