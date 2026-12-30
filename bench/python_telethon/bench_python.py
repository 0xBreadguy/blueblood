#!/usr/bin/env python3
"""
Python MTProto 2.0 Benchmark (Telethon / cryptg + pure-Python fallback)
Matches exact payloads, wire framing, and checksums of rust_grammers_bench and blueblood.

Run with Telethon + cryptg (recommended):
  uv run --with telethon --with cryptg bench/python_telethon/bench_python.py fixtures all

Or pure Python (auto-detects whether telethon/cryptg/cryptography are available):
  python3 bench/python_telethon/bench_python.py fixtures all
"""

import asyncio
import gzip
import hashlib
import hmac
import json
import os
import struct
import sys
import time
import zlib

HAS_TELETHON = False
HAS_CRYPTG = False
HAS_CRYPTOGRAPHY = False

try:
    import cryptg  # type: ignore
    HAS_CRYPTG = True
except ImportError:
    cryptg = None

try:
    from telethon.crypto import aes as telethon_aes  # type: ignore
    from telethon.crypto.factorization import Factorization  # type: ignore
    HAS_TELETHON = True
except ImportError:
    telethon_aes = None
    Factorization = None

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # type: ignore
    HAS_CRYPTOGRAPHY = True
except ImportError:
    Cipher = algorithms = modes = None


def emit(name: str, iters: int, total_ns: int, checksum: int, extra: str) -> None:
    per_iter = total_ns / iters
    print(json.dumps({
        "bench": name,
        "iters": iters,
        "total_ns": total_ns,
        "per_iter_ns": round(per_iter, 2),
        "checksum": checksum,
        "extra": extra,
    }))


def make_auth_key() -> tuple[bytes, bytes]:
    raw = bytes((i * 7 + 3) & 0xFF for i in range(256))
    sha1 = hashlib.sha1(raw).digest()
    return raw, sha1[12:20]


def calc_key(auth_key: bytes, msg_key: bytes, x: int) -> tuple[bytes, bytes]:
    sha_a = hashlib.sha256(msg_key + auth_key[x : x + 36]).digest()
    sha_b = hashlib.sha256(auth_key[40 + x : 40 + x + 36] + msg_key).digest()
    aes_key = sha_a[0:8] + sha_b[8:24] + sha_a[24:32]
    aes_iv = sha_b[0:8] + sha_a[8:24] + sha_b[24:32]
    return aes_key, aes_iv


def ige_encrypt(data: bytes, key: bytes, iv: bytes, use_c: bool) -> bytes:
    if use_c and HAS_CRYPTG:
        return cryptg.encrypt_ige(data, key, iv)
    if HAS_TELETHON:
        # Telethon falls back to pyaes when cryptg is absent; force pyaes for pure mode
        if not use_c:
            import pyaes  # type: ignore
            aes = pyaes.AES(key)
            iv1 = iv[:16]
            iv2 = iv[16:]
            out = bytearray(len(data))
            for off in range(0, len(data), 16):
                plain = data[off : off + 16]
                x = bytes(a ^ b for a, b in zip(plain, iv1))
                enc = bytes(aes.encrypt(x))
                c = bytes(a ^ b for a, b in zip(enc, iv2))
                out[off : off + 16] = c
                iv1 = c
                iv2 = plain
            return bytes(out)
        return telethon_aes.AES.encrypt_ige(data, key, iv)
    raise RuntimeError("Neither telethon nor cryptg is installed; run via `uv run --with telethon --with cryptg`")


def ige_decrypt(data: bytes, key: bytes, iv: bytes, use_c: bool) -> bytes:
    if use_c and HAS_CRYPTG:
        return cryptg.decrypt_ige(data, key, iv)
    if HAS_TELETHON:
        if not use_c:
            import pyaes  # type: ignore
            aes = pyaes.AES(key)
            iv1 = iv[:16]
            iv2 = iv[16:]
            out = bytearray(len(data))
            for off in range(0, len(data), 16):
                ct = data[off : off + 16]
                x = bytes(a ^ b for a, b in zip(ct, iv2))
                dec = bytes(aes.decrypt(x))
                p = bytes(a ^ b for a, b in zip(dec, iv1))
                out[off : off + 16] = p
                iv1 = ct
                iv2 = p
            return bytes(out)
        return telethon_aes.AES.decrypt_ige(data, key, iv)
    raise RuntimeError("Neither telethon nor cryptg is installed")


def encrypt_v2(body: bytes, auth_key: bytes, x: int, use_c: bool) -> tuple[bytes, bytes]:
    mk = hashlib.sha256(auth_key[88 + x : 88 + x + 32] + body).digest()[8:24]
    key, iv = calc_key(auth_key, mk, x)
    ct = ige_encrypt(body, key, iv, use_c)
    return mk, ct


def decrypt_v2(packet: bytes, auth_key: bytes, key_id: bytes, x: int, use_c: bool) -> bytes:
    assert packet[:8] == key_id
    mk = packet[8:24]
    key, iv = calc_key(auth_key, mk, x)
    plain = ige_decrypt(packet[24:], key, iv, use_c)
    our_mk = hashlib.sha256(auth_key[88 + x : 88 + x + 32] + plain).digest()[8:24]
    assert hmac.compare_digest(mk, our_mk)
    return plain


def build_server_packet(auth_key: bytes, key_id: bytes, payload: bytes, use_c: bool) -> bytes:
    pad = 16 + (16 - (len(payload) % 16))
    body = payload + bytes([0x3C]) * pad
    mk, ct = encrypt_v2(body, auth_key, 8, use_c)
    return key_id + mk + ct


def bench_mtproto_v2(name: str, payload_len: int, iters: int, use_c: bool) -> None:
    auth_key, key_id = make_auth_key()
    base = bytearray((i * 31 + 17) & 0xFF for i in range(payload_len))
    pad = 16 + (16 - (payload_len % 16))
    pad_bytes = bytes([0x5A]) * pad
    srv_pkt = build_server_packet(auth_key, key_id, bytes(base), use_c)
    check = decrypt_v2(srv_pkt, auth_key, key_id, 8, use_c)
    assert check[:payload_len] == base

    checksum = 0
    t0 = time.perf_counter_ns()
    for it in range(iters):
        b0 = (base[0] + (it & 0xFF)) & 0xFF
        body = bytes([b0]) + bytes(base[1:]) + pad_bytes
        mk, ct = encrypt_v2(body, auth_key, 0, use_c)
        checksum = (checksum + mk[0] + ct[0]) & 0xFFFFFFFFFFFFFFFF

        plain = decrypt_v2(srv_pkt, auth_key, key_id, 8, use_c)
        checksum = (checksum + plain[0] + plain[payload_len - 1]) & 0xFFFFFFFFFFFFFFFF
    elapsed = time.perf_counter_ns() - t0
    tag = "telethon_cryptg" if use_c else "telethon_pyaes"
    emit(name, iters, elapsed, checksum, tag)


def bench_obfuscated_ctr_64kb(iters: int) -> None:
    key = bytes([0x42]) * 32
    iv = bytes([0x42]) * 16
    tx_buf = bytes([0xAB]) * 65536
    rx_buf = bytes([0xCD]) * 65536
    if HAS_CRYPTOGRAPHY:
        tx = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
        rx = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
        checksum = 0
        t0 = time.perf_counter_ns()
        for _ in range(iters):
            tx_buf = tx.update(tx_buf)
            rx_buf = rx.update(rx_buf)
            checksum = (checksum + tx_buf[0] + rx_buf[0]) & 0xFFFFFFFFFFFFFFFF
        emit("obfuscated_ctr_64KB_openssl", iters, time.perf_counter_ns() - t0, checksum, "python_cryptography_ctr")
    elif HAS_TELETHON:
        import pyaes  # type: ignore
        tx = pyaes.AESModeOfOperationCTR(key, pyaes.Counter(int.from_bytes(iv, "big")))
        rx = pyaes.AESModeOfOperationCTR(key, pyaes.Counter(int.from_bytes(iv, "big")))
        n = min(iters, 20)
        checksum = 0
        t0 = time.perf_counter_ns()
        for _ in range(n):
            o1 = tx.encrypt(tx_buf)
            o2 = rx.encrypt(rx_buf)
            checksum = (checksum + o1[0] + o2[0]) & 0xFFFFFFFFFFFFFFFF
        emit("obfuscated_ctr_64KB_pure", n, time.perf_counter_ns() - t0, checksum, "telethon_pyaes_ctr")


def bench_transport_full_64kb(iters: int) -> None:
    payload = bytes([0x5A]) * 65536
    send_seq = 0
    recv_seq = 0
    checksum = 0
    t0 = time.perf_counter_ns()
    for _ in range(iters):
        hdr = struct.pack("<ii", len(payload) + 12, send_seq)
        body = hdr + payload
        crc = zlib.crc32(body) & 0xFFFFFFFF
        pkt = body + struct.pack("<I", crc)
        send_seq += 1

        plen, seq = struct.unpack_from("<ii", pkt, 0)
        if seq != recv_seq:
            raise RuntimeError(f"Full transport sequence mismatch: got {seq}, expected {recv_seq}")
        got_crc = struct.unpack_from("<I", pkt, plen - 4)[0]
        want_crc = zlib.crc32(pkt[: plen - 4]) & 0xFFFFFFFF
        if got_crc != want_crc:
            raise RuntimeError(f"Full transport CRC32 mismatch: got {got_crc:#x}, expected {want_crc:#x}")
        recv_seq += 1
        checksum = (checksum + (plen - 12)) & 0xFFFFFFFFFFFFFFFF
    emit("transport_full_64KB", iters, time.perf_counter_ns() - t0, checksum, "python_zlib_crc32")


def bench_transport_abridged_1kb(iters: int) -> None:
    payload = bytes([0x5A]) * 1024
    checksum = 0
    t0 = time.perf_counter_ns()
    for _ in range(iters):
        words = len(payload) >> 2
        pkt = struct.pack("<I", 0x7F | (words << 8)) + payload
        b0 = pkt[0]
        assert b0 == 0x7F
        w = struct.unpack_from("<i", pkt, 0)[0] >> 8
        blen = w * 4
        checksum = (checksum + blen) & 0xFFFFFFFFFFFFFFFF
    emit("transport_abridged_1KB", iters, time.perf_counter_ns() - t0, checksum, "python_struct")


def bench_dh_factorize_pq(iters: int) -> None:
    pqs = (1470626929934143021, 2363612107535801713, 2804275833720261793)
    if HAS_TELETHON:
        factor = Factorization.factorize
        tag = "telethon_factorize"
    else:
        import math
        def factor(pq: int) -> tuple[int, int]:
            for c in (43, 47, 53, 59, 61):
                cc = c * (pq // 103)
                y = 3 * (pq // 7)
                m = 7 * (pq // 13)
                g = r = q = 1
                x = ys = 0
                while g == 1:
                    x = y
                    for _ in range(r):
                        y = (y * y + cc) % pq
                    k = 0
                    while k < r and g == 1:
                        ys = y
                        for _ in range(min(m, r - k)):
                            y = (y * y + cc) % pq
                            q = (q * abs(x - y)) % pq
                        g = math.gcd(q, pq)
                        k += m
                    r *= 2
                if g == pq:
                    while True:
                        ys = (ys * ys + cc) % pq
                        g = math.gcd(abs(x - ys), pq)
                        if g > 1:
                            break
                p, q2 = g, pq // g
                if p != 1:
                    return (p, q2) if p < q2 else (q2, p)
            raise RuntimeError("factorize failed")
        tag = "python_pollard_brent"

    checksum = 0
    t0 = time.perf_counter_ns()
    for _ in range(iters):
        for pq in pqs:
            p, q = factor(pq)
            assert p * q == pq
            checksum = (checksum + (p ^ q)) & 0xFFFFFFFFFFFFFFFF
    emit("dh_factorize_pq", iters, time.perf_counter_ns() - t0, checksum, tag)


def bench_tl_schema_parse(fixtures_dir: str, iters: int) -> None:
    with open(os.path.join(fixtures_dir, "api.tl"), "r", encoding="utf-8") as f:
        api_tl = f.read()
    with open(os.path.join(fixtures_dir, "mtproto.tl"), "r", encoding="utf-8") as f:
        mtproto_tl = f.read()

    def parse_file(text: str) -> list[tuple[str, int, list[tuple[str, str]], str]]:
        defs = []
        for raw_line in text.splitlines():
            idx = raw_line.find("//")
            if idx != -1:
                raw_line = raw_line[:idx]
            line = raw_line.strip()
            if not line or line.startswith("---"):
                continue
            if line.endswith(";"):
                line = line[:-1].strip()
            eq = line.find("=")
            if eq == -1:
                continue
            lhs = line[:eq].strip()
            rhs = line[eq + 1 :].strip()
            toks = lhs.split()
            if not toks:
                continue
            head = toks[0]
            if "#" in head:
                name, h = head.split("#", 1)
                cid = int(h, 16)
            else:
                name = head
                if name in ("int", "long", "double", "string", "vector"):
                    continue
                cid = zlib.crc32(line.encode("utf-8")) & 0xFFFFFFFF
            params = []
            for t in toks[1:]:
                if ":" in t:
                    pn, pt = t.split(":", 1)
                    params.append((pn, pt))
            defs.append((name, cid, params, rhs))
        return defs

    checksum = 0
    t0 = time.perf_counter_ns()
    for _ in range(iters):
        d1 = parse_file(api_tl)
        d2 = parse_file(mtproto_tl)
        assert len(d1) + len(d2) > 1500
        for _, cid, _, _ in d1:
            checksum = (checksum + cid) & 0xFFFFFFFFFFFFFFFF
        for _, cid, _, _ in d2:
            checksum = (checksum + cid) & 0xFFFFFFFFFFFFFFFF
    emit("tl_schema_parse", iters, time.perf_counter_ns() - t0, checksum, "python_tl_parser")


def decode_dialogs_slice_py(buf: bytes) -> tuple[int, int, int]:
    pos = 0
    cid, _count, v1, nd = struct.unpack_from("<IiII", buf, pos)
    assert cid == 0x71E094F3 and v1 == 0x1CB5C415
    pos += 16

    def read_bytes() -> bytes:
        nonlocal pos
        b0 = buf[pos]
        if b0 < 254:
            ln = b0
            start = pos + 1
            tot = 1 + ln
        else:
            ln = buf[pos + 1] | (buf[pos + 2] << 8) | (buf[pos + 3] << 16)
            start = pos + 4
            tot = 4 + ln
        rem = tot & 3
        pos += tot if rem == 0 else tot + (4 - rem)
        return buf[start : start + ln]

    dialogs = []
    for _ in range(nd):
        dcid, flags, pcid = struct.unpack_from("<III", buf, pos)
        assert dcid == 0xFC89F7F3
        pid = struct.unpack_from("<q", buf, pos + 12)[0]
        pos += 20
        top_msg = struct.unpack_from("<i", buf, pos)[0]
        pos += 28
        ncid, nflags = struct.unpack_from("<II", buf, pos)
        assert ncid == 0x99622C0C
        pos += 8
        if nflags & 1:
            pos += 4
        if nflags & 2:
            pos += 4
        if nflags & 4:
            pos += 4
        if flags & 1:
            pos += 4
        folder = 0
        if flags & 16:
            folder = struct.unpack_from("<i", buf, pos)[0]
            pos += 4
        if flags & 32:
            pos += 4
        dialogs.append((pcid, pid, top_msg, folder))

    v2, nm = struct.unpack_from("<II", buf, pos)
    assert v2 == 0x1CB5C415
    pos += 8
    msgs = []
    for _ in range(nm):
        mcid, flags, flags2, mid = struct.unpack_from("<IIIi", buf, pos)
        assert mcid == 0x7600B9D3
        pos += 16
        if flags & 256:
            pos += 12
        if flags & 536870912:
            pos += 4
        if flags2 & 4096:
            read_bytes()
        pos += 12  # peer_id
        if flags & 268435456:
            pos += 12
        if flags & 2048:
            pos += 8
        if flags2 & 1:
            pos += 8
        date = struct.unpack_from("<i", buf, pos)[0]
        pos += 4
        text = read_bytes().decode("utf-8")
        if flags & 1024:
            pos += 8
        if flags & 32768:
            pos += 4
        if flags & 65536:
            read_bytes()
        if flags & 131072:
            pos += 8
        if flags & 33554432:
            pos += 4
        msgs.append((mid, date, text))

    v3, nc = struct.unpack_from("<II", buf, pos)
    assert v3 == 0x1CB5C415
    pos += 8
    channels = []
    for _ in range(nc):
        ccid, flags, _f2, ch_id = struct.unpack_from("<IIIq", buf, pos)
        assert ccid == 0x7AD15240
        pos += 20
        ah = 0
        if flags & 8192:
            ah = struct.unpack_from("<q", buf, pos)[0]
            pos += 8
        title = read_bytes().decode("utf-8")
        uname = read_bytes().decode("utf-8") if (flags & 64) else ""
        photo_cid, _dt = struct.unpack_from("<Ii", buf, pos)
        assert photo_cid == 0x37C1011C
        pos += 8
        if flags & 131072:
            pos += 4
        channels.append((ch_id, ah, title, uname))

    v4, nu = struct.unpack_from("<II", buf, pos)
    assert v4 == 0x1CB5C415
    pos += 8
    users = []
    for _ in range(nu):
        ucid, flags, _f2, uid = struct.unpack_from("<IIIq", buf, pos)
        assert ucid == 0xB1B8CC83
        pos += 20
        ah = 0
        if flags & 1:
            ah = struct.unpack_from("<q", buf, pos)[0]
            pos += 8
        first = read_bytes().decode("utf-8") if (flags & 2) else ""
        last = read_bytes().decode("utf-8") if (flags & 4) else ""
        uname = read_bytes().decode("utf-8") if (flags & 8) else ""
        if flags & 16:
            read_bytes()
        if flags & 4194304:
            read_bytes()
        users.append((uid, ah, first, last, uname))

    return len(dialogs), len(channels), len(users)


def bench_tl_gzip_unpack_dialogs(fixtures_dir: str, iters: int) -> None:
    with open(os.path.join(fixtures_dir, "dialogs_slice_tl_gz.bin"), "rb") as f:
        tl_gz = f.read()
    checksum = 0
    t0 = time.perf_counter_ns()
    for _ in range(iters):
        cid = struct.unpack_from("<I", tl_gz, 0)[0]
        assert cid == 0x3072CFA1
        b0 = tl_gz[4]
        if b0 < 254:
            gz_bytes = tl_gz[5 : 5 + b0]
        else:
            ln = tl_gz[5] | (tl_gz[6] << 8) | (tl_gz[7] << 16)
            gz_bytes = tl_gz[8 : 8 + ln]
        raw = gzip.decompress(gz_bytes)
        nd, nc, nu = decode_dialogs_slice_py(raw)
        assert nd == 100 and nc == 50 and nu == 50
        checksum = (checksum + nd + nc + nu) & 0xFFFFFFFFFFFFFFFF
    emit("tl_gzip_unpack_dialogs", iters, time.perf_counter_ns() - t0, checksum, "python_gzip+tl_decode")


async def bench_tcp_loopback_rpc_500(use_c: bool) -> None:
    rounds = 500
    auth_key, key_id = make_auth_key()
    reply_body = bytes([0x42]) * 64
    srv_pkt = build_server_packet(auth_key, key_id, reply_body, use_c)
    framed_reply = struct.pack("<i", len(srv_pkt)) + srv_pkt

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        init = await reader.readexactly(4)
        assert init == b"\xee\xee\xee\xee"
        for _ in range(rounds):
            hdr = await reader.readexactly(4)
            flen = struct.unpack("<i", hdr)[0]
            assert flen >= 96
            data = await reader.readexactly(flen)
            assert data[:8] == key_id
            writer.write(framed_reply)
            await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    sock = writer.get_extra_info("socket")
    if sock is not None:
        import socket
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    writer.write(b"\xee\xee\xee\xee")
    req_tl = struct.pack("<IIII", 0x0D91A548, 0x1CB5C415, 1, 0xF7C1B13F)
    msg_id = 0
    seq = 0
    checksum = 0

    t0 = time.perf_counter_ns()
    for _ in range(rounds):
        # Clock-based ID and fresh random padding, as in grammers' push/finalize
        now = time.time_ns()
        msg_id = max(((now // 1_000_000_000) << 32) | ((now % 1_000_000_000) << 2), msg_id + 4)
        seq += 2
        inner = struct.pack("<qqqii", 0x1122334455667788, 0x0102030405060708, msg_id, seq - 1, len(req_tl)) + req_tl
        pad = 16 + (16 - (len(inner) % 16))
        body = inner + os.urandom(pad)
        mk, ct = encrypt_v2(body, auth_key, 0, use_c)
        pkt = key_id + mk + ct
        writer.write(struct.pack("<i", len(pkt)) + pkt)
        await writer.drain()

        rhdr = await reader.readexactly(4)
        rlen = struct.unpack("<i", rhdr)[0]
        rpkt = await reader.readexactly(rlen)
        plain = decrypt_v2(rpkt, auth_key, key_id, 8, use_c)
        checksum = (checksum + plain[0]) & 0xFFFFFFFFFFFFFFFF
    elapsed = time.perf_counter_ns() - t0

    writer.close()
    server.close()
    await server.wait_closed()
    tag = "telethon_cryptg_asyncio" if use_c else "telethon_pyaes_asyncio"
    name = "tcp_loopback_rpc_500_cryptg" if use_c else "tcp_loopback_rpc_500_pyaes"
    emit(name, rounds, elapsed, checksum, tag)


def main() -> None:
    if len(sys.argv) == 2 and sys.argv[1] == "--version":
        print(f"python_telethon_bench 0.1.0 (telethon={HAS_TELETHON}, cryptg={HAS_CRYPTG}, cryptography={HAS_CRYPTOGRAPHY})")
        return
    if len(sys.argv) < 3:
        print("usage: bench_python.py <fixtures_dir> <all|bench_name> | --version", file=sys.stderr)
        sys.exit(2)
    fixtures_dir = sys.argv[1]
    mode = sys.argv[2]
    run_all = mode == "all"
    ran = False

    if HAS_CRYPTG:
        if run_all or mode == "mtproto_v2_64B_cryptg":
            bench_mtproto_v2("mtproto_v2_64B_cryptg", 64, 50000, True); ran = True
        if run_all or mode == "mtproto_v2_4KB_cryptg":
            bench_mtproto_v2("mtproto_v2_4KB_cryptg", 4096, 10000, True); ran = True
        if run_all or mode == "mtproto_v2_64KB_cryptg":
            bench_mtproto_v2("mtproto_v2_64KB_cryptg", 65536, 1000, True); ran = True
        if run_all or mode == "mtproto_v2_1MB_cryptg":
            bench_mtproto_v2("mtproto_v2_1MB_cryptg", 1048576, 100, True); ran = True

    if HAS_TELETHON:
        if run_all or mode == "mtproto_v2_64B_pyaes":
            bench_mtproto_v2("mtproto_v2_64B_pyaes", 64, 500, False); ran = True
        if run_all or mode == "mtproto_v2_4KB_pyaes":
            bench_mtproto_v2("mtproto_v2_4KB_pyaes", 4096, 30, False); ran = True
        if run_all or mode == "mtproto_v2_64KB_pyaes":
            bench_mtproto_v2("mtproto_v2_64KB_pyaes", 65536, 5, False); ran = True

    if run_all or mode == "obfuscated_ctr_64KB":
        bench_obfuscated_ctr_64kb(2000); ran = True
    if run_all or mode == "transport_full_64KB":
        bench_transport_full_64kb(5000); ran = True
    if run_all or mode == "transport_abridged_1KB":
        bench_transport_abridged_1kb(100000); ran = True
    if run_all or mode == "dh_factorize_pq":
        bench_dh_factorize_pq(50); ran = True
    if run_all or mode == "tl_schema_parse":
        bench_tl_schema_parse(fixtures_dir, 20); ran = True
    if run_all or mode == "tl_gzip_unpack_dialogs":
        bench_tl_gzip_unpack_dialogs(fixtures_dir, 200); ran = True
    if HAS_CRYPTG and (run_all or mode == "tcp_loopback_rpc_500_cryptg"):
        asyncio.run(bench_tcp_loopback_rpc_500(True)); ran = True
    if HAS_TELETHON and (run_all or mode == "tcp_loopback_rpc_500_pyaes"):
        asyncio.run(bench_tcp_loopback_rpc_500(False)); ran = True

    if not ran:
        print(f"bench_python.py: unknown or unavailable benchmark '{mode}'", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
