#!/usr/bin/env python3
"""Quick Mistake: một lệnh từ Chal.pcap ra flag.

Chạy từ thư mục gốc dự án:
    .venv/bin/python -I scripts/03_solve.py [đường_dẫn_pcap] [--expect evidence/03_flag.txt]

Seed, nonce, ciphertext, khóa, token và connection ID đều đọc từ pcap; script không viết cứng
giá trị nào trong số đó. Thứ duy nhất không nằm trong pcap là khuôn flag nite{IP_CID_token},
lấy từ writeup chính thức.

Gộp logic của 03_decrypt_telemetry_keylog.py và 03_decrypt_flag_token.py, tshark lo phần QUIC/HTTP3.
Archive bị đánh cắp chỉ đọc trong bộ nhớ, không giải nén ra đĩa và không chạy.
"""
import argparse
import base64
import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PCAP = ROOT / "anchor" / "03_quick_mistake" / "Chal.pcap"
TSHARK = shutil.which("tshark") or "/usr/local/bin/tshark"


def tshark(pcap, display_filter, fields, keylog=None):
    """Chạy tshark, trả về danh sách dict {trường: giá trị}."""
    cmd = [TSHARK, "-r", str(pcap), "-Y", display_filter, "-T", "fields", "-E", "separator=/t"]
    if keylog:
        cmd += ["-o", f"tls.keylog_file:{keylog}"]
    for name in fields:
        cmd += ["-e", name]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    return [dict(zip(fields, line.split("\t"))) for line in out.splitlines()]


def read_telemetry(pcap):
    """Bước 1: lấy seed/salt/info và các mảnh keylog từ những gói UDP mang JSON rõ."""
    params, chunks, total = None, {}, None
    for row in tshark(pcap, "udp.payload", ["frame.number", "udp.payload"]):
        try:
            msg = json.loads(bytes.fromhex(row["udp.payload"]))
        except ValueError:  # không phải JSON (QUIC thật, DNS...)
            continue
        if not isinstance(msg, dict):
            continue
        if msg.get("type") == "handshake_init":
            params = params or msg
        elif msg.get("type") == "telemetry_sslkeylog":
            chunks.setdefault(msg["seq"], msg)  # pcap có gói lặp, giữ bản đầu
            total = msg["total_chunks"]
    if params is None or not chunks:
        sys.exit("[FAIL] Không thấy telemetry JSON trong pcap")
    if sorted(chunks) != list(range(total)):
        sys.exit(f"[FAIL] Thiếu mảnh keylog: có {sorted(chunks)}, cần {total}")
    return params, [chunks[i] for i in range(total)]


def recover_keylog(params, chunks):
    """Bước 2: HKDF(seed) -> AES-GCM. JSON không nói rõ hash/độ dài khóa nên thử đủ 6 tổ hợp."""
    seed = params["seed"]
    ikms = [("seed hex", bytes.fromhex(seed)), ("seed ASCII", seed.encode())]
    kdfs = [("SHA256", hashes.SHA256, 16), ("SHA256", hashes.SHA256, 32), ("SHA384", hashes.SHA384, 32)]
    for ikm_name, ikm in ikms:
        for hash_name, algo, length in kdfs:
            key = HKDF(algorithm=algo(), length=length, salt=params["salt"].encode(),
                       info=params["info"].encode()).derive(ikm)
            try:
                parts = [AESGCM(key).decrypt(base64.b64decode(c["nonce_b64"]),
                                             base64.b64decode(c["ct_b64"]) + base64.b64decode(c["tag_b64"]),
                                             None) for c in chunks]
            except InvalidTag:
                continue
            return b"".join(parts), f"{ikm_name}, HKDF-{hash_name}, khóa {length} byte"
    sys.exit("[FAIL] Không tổ hợp HKDF nào khớp tag GCM")


def find_hijack(pcap):
    """Bước 3: SCID trong gói Initial xuất hiện từ hai IP; IP dùng sau là attacker."""
    owner = {}
    for row in tshark(pcap, "quic.long.packet_type == 0", ["ip.src", "quic.scid"]):
        ip, cid = row["ip.src"], row["quic.scid"].split(",")[0]
        if owner.setdefault(cid, ip) != ip:
            return ip, owner[cid], cid
    sys.exit("[FAIL] Không thấy connection ID nào bị IP khác dùng lại")


def fetch_bodies(pcap, keylog, attacker):
    """Bước 4: giải mã HTTP/3, ghép mỗi GET của attacker với phản hồi 200 cùng stream."""
    rows = tshark(pcap, f"http3 && ip.addr == {attacker}",
                  ["frame.number", "ip.src", "quic.stream.stream_id",
                   "http3.headers.path", "http3.headers.status", "http3.data"], keylog)
    pending, bodies = {}, {}
    for r in rows:
        # Một gói có thể chở cả stream điều khiển; stream của request đứng cuối.
        stream = r["quic.stream.stream_id"].split(",")[-1]
        if r["ip.src"] == attacker and r["http3.headers.path"]:
            pending[stream] = r["http3.headers.path"]
        elif r["http3.headers.status"] == "200" and stream in pending:
            path = pending.pop(stream)  # pop: bỏ qua gói phản hồi lặp
            bodies[path] = bytes.fromhex(r["http3.data"].replace(",", ""))
            print(f"    gói {r['frame.number']}: GET {path} -> {len(bodies[path])} byte")
    return bodies


def read_env(archive):
    """Bước 5: đọc .env trong app.tar.gz ngay trong bộ nhớ."""
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        member = next(m for m in tar.getmembers() if m.isfile() and Path(m.name).name == ".env")
        text = tar.extractfile(member).read().decode()
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


def main():
    ap = argparse.ArgumentParser(description="Quick Mistake: Chal.pcap -> flag")
    ap.add_argument("pcap", nargs="?", default=DEFAULT_PCAP, type=Path)
    ap.add_argument("--expect", type=Path, help="file có flag ở dòng đầu để đối chiếu")
    args = ap.parse_args()

    params, chunks = read_telemetry(args.pcap)
    print(f"[1] Telemetry: seed {params['seed'][:8]}..., {len(chunks)} mảnh keylog")

    keylog, how = recover_keylog(params, chunks)
    print(f"[2] Keylog: {len(keylog.splitlines())} dòng ({how})")

    attacker, victim, cid = find_hijack(args.pcap)
    print(f"[3] CID {cid} của {victim} bị {attacker} dùng lại")

    print("[4] HTTP/3 của attacker:")
    with tempfile.TemporaryDirectory() as tmp:
        keylog_file = Path(tmp) / "keylog.txt"
        keylog_file.write_bytes(keylog)
        bodies = fetch_bodies(args.pcap, keylog_file, attacker)
    if not {"/source", "/flag"} <= bodies.keys():
        sys.exit(f"[FAIL] Thiếu /source hoặc /flag, chỉ có {sorted(bodies)}")

    token = bodies["/flag"].strip()
    token += b"=" * (-len(token) % 4)
    tail = Fernet(read_env(bodies["/source"])["AES_FLAG_KEY"]).decrypt(token).decode()
    print(f"[5] Token Fernet -> {tail}")

    flag = f"nite{{{attacker}_{cid}_{tail}"  # tail đã có dấu } ở cuối
    print(f"\nFLAG: {flag}")

    if args.expect:
        same = args.expect.read_text().splitlines()[0].strip() == flag
        print(f"Đối chiếu {args.expect}: {'KHỚP' if same else 'KHÁC'}")
        if not same:
            sys.exit(1)


if __name__ == "__main__":
    main()
