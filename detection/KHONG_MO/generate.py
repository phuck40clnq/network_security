"""KHÔNG MỞ trước khi chạy score.py. Sinh pcap mô phỏng + đáp án (AI viết).
Cần aioquic (cài ở venv riêng). Chạy: <venv>/bin/python -I detection/KHONG_MO/generate.py
"""
import base64, datetime, io, ipaddress, json, hashlib, os, random, secrets, struct
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection

HERE = Path(__file__).resolve().parent
CAPS = HERE.parent / "captures"
R = random.SystemRandom()
SERVER, ADMIN, QPORT = "203.0.113.100", "198.51.100.5", 4433

# ---------- chứng thư tự ký ----------
_key = ec.generate_private_key(ec.SECP256R1())
_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "service.example")])
_now = datetime.datetime.now(datetime.timezone.utc)
_cert = (x509.CertificateBuilder().subject_name(_name).issuer_name(_name).public_key(_key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(_now - datetime.timedelta(days=9))
         .not_valid_after(_now + datetime.timedelta(days=90)).sign(_key, hashes.SHA256()))


# ---------- ghi gói ----------
def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f">{len(b)//2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def frame(src, dst, proto, seg):
    s, d = ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed
    pseudo = s + d + struct.pack(">BBH", 0, proto, len(seg))
    off = 6 if proto == 17 else 16
    c = csum(pseudo + seg) or 0xFFFF
    seg = seg[:off] + struct.pack(">H", c) + seg[off + 2:]
    h = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(seg), R.randrange(1, 65535), 0x4000, 64, proto, 0, s, d)
    h = h[:10] + struct.pack(">H", csum(h)) + h[12:]
    mac = lambda ip: b"\x02\x00" + ip
    return mac(d) + mac(s) + b"\x08\x00" + h + seg


class Cap:
    def __init__(self):
        self.pk = []  # (t, bytes, tag)

    def udp(self, t, src, sp, dst, dp, data, tag=None):
        self.pk.append((t, frame(src, dst, 17, struct.pack(">HHHH", sp, dp, 8 + len(data), 0) + data), tag))

    def http(self, t, src, dst, req, resp, tag=None):
        sp, a, b = R.randrange(40000, 60000), R.randrange(1 << 31), R.randrange(1 << 31)

        def tcp(frm, seq, ack, fl, data=b"", tg=None):
            nonlocal t
            t += R.uniform(.001, .006)
            x, y, p, q = (src, dst, sp, 80) if frm else (dst, src, 80, sp)
            self.pk.append((t, frame(x, y, 6, struct.pack(">HHIIBBHHH", p, q, seq, ack, 0x50, fl, 64240, 0, 0) + data), tg))
        tcp(1, a, 0, 2); tcp(0, b, a + 1, 18); tcp(1, a + 1, b + 1, 16)
        tcp(1, a + 1, b + 1, 24, req, tag)
        n, m = a + 1 + len(req), b + 1 + len(resp)
        tcp(0, b + 1, n, 16); tcp(0, b + 1, n, 24, resp); tcp(1, n, m, 17); tcp(0, m, n + 1, 17); tcp(1, n + 1, m + 1, 16)

    def save(self, path):
        self.pk.sort(key=lambda p: p[0])
        base = 1766000000 + R.randrange(86400)
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for t, d, _ in self.pk:
                us = int((base + t) * 1e6)
                f.write(struct.pack("<IIII", us // 10**6, us % 10**6, len(d), len(d)) + d)

    def frames(self, tag):
        return [i for i, p in enumerate(self.pk, 1) if p[2] == tag]


class Quic:
    """Một phiên QUIC/HTTP3 thật do aioquic sinh, truyền trong bộ nhớ."""
    def __init__(self, cap, ip, t):
        self.cap, self.addr, self.t, self.tag = cap, (ip, R.randrange(49152, 65000)), t, None
        self.log = io.StringIO()
        cc = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name="service.example",
                               secrets_log_file=self.log)
        cc.verify_mode = 0
        sc = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
        sc.certificate, sc.private_key = _cert, _key
        self.c = QuicConnection(configuration=cc)
        self.c.connect((SERVER, QPORT), now=t)
        self.s = QuicConnection(configuration=sc,
                                original_destination_connection_id=self.c.original_destination_connection_id)
        self.hc = self.hs = None
        self.run(.2)

    def run(self, dur):
        end = self.t + dur
        while self.t < end:
            moved = False
            for a, b, up in ((self.c, self.s, 1), (self.s, self.c, 0)):
                for data, to in a.datagrams_to_send(now=self.t):
                    moved = True
                    self.t += R.uniform(.0005, .002)
                    src, dst = (self.addr, (SERVER, QPORT)) if up else ((SERVER, QPORT), to)
                    self.cap.udp(self.t, *src, *dst, data, self.tag)
                    b.receive_datagram(data, src, now=self.t)
                self.events(b, not up)
            if not moved:
                ts = [x for x in (self.c.get_timer(), self.s.get_timer()) if x]
                n = min(ts, default=end)
                if n >= end:
                    self.t = end
                    break
                self.t = max(self.t, n)
                for x in (self.c, self.s):
                    if x.get_timer() and x.get_timer() <= self.t:
                        x.handle_timer(now=self.t)

    def events(self, q, client):
        h = "hc" if client else "hs"
        while (e := q.next_event()) is not None:
            if getattr(self, h) is None and q._handshake_complete:
                setattr(self, h, H3Connection(q))
            if getattr(self, h):
                for x in getattr(self, h).handle_event(e):
                    if not client and isinstance(x, HeadersReceived):
                        body = os.urandom(R.randrange(150, 1900))
                        self.hs.send_headers(x.stream_id, [(b":status", b"200")])
                        self.hs.send_data(x.stream_id, body, True)

    def get(self, path, t=None):
        if t:
            self.run(max(0, t - self.t))
        assert self.hc, "bắt tay chưa xong"
        sid = self.c.get_next_available_stream_id()
        self.hc.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"),
                                   (b":authority", b"service.example"), (b":path", path)], True)
        self.run(.15)


# ---------- khối dựng ----------
USED = set()


def outside():
    while True:
        ip = f"192.0.2.{R.randrange(10, 250)}"
        if ip not in USED:
            USED.add(ip)
            return ip


def inside():
    while True:
        ip = f"198.51.100.{R.randrange(20, 200)}"
        if ip not in USED:
            USED.add(ip)
            return ip


def req(method, uri, host, body=b"", ua="curl/8.7.1"):
    extra = f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n" if body else ""
    return f"{method} {uri} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\nAccept: */*\r\n{extra}\r\n".encode() + body


def resp(body, ctype="text/plain", code="200 OK"):
    body = body.encode()
    return f"HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body


def noise(cap, dur=14):
    """Nền giống nhau ở mọi file."""
    hosts = [inside() for _ in range(3)]
    for _ in range(R.randrange(25, 40)):
        t, h, p, i = R.uniform(0, dur), R.choice(hosts), R.randrange(1024, 65000), os.urandom(2)
        n = R.choice(["example.com", "updates.example.net", "cdn.example.org", "mail.example.com"])
        q = b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\0\0\1\0\1"
        cap.udp(t, h, p, "8.8.8.8", 53, i + b"\1\0\0\1\0\0\0\0\0\0" + q)
        cap.udp(t + .03, "8.8.8.8", 53, h, p, i + b"\x81\x80\0\1\0\1\0\0\0\0" + q + b"\xc0\x0c\0\1\0\1\0\0\1\x2c\0\4" + os.urandom(4))
    for _ in range(3):
        cap.http(R.uniform(0, dur), ADMIN, SERVER, req("GET", "/health", "internal-status"), resp("ok"))
    cap.http(R.uniform(0, dur), outside(), SERVER, req("GET", R.choice(["/", "/status", "/docs/telemetry-guide"]), "service.example"), resp("hello"))
    cap.http(R.uniform(0, dur), hosts[0], SERVER, req("POST", "/api/notes", "service.example", b'{"content": "hello"}'),
             resp('{"status": "saved"}', "application/json"))
    for ip in (outside(), hosts[1]):
        s = Quic(cap, ip, R.uniform(0, 5))
        for _ in range(R.randrange(1, 4)):
            s.get(b"/notes", s.t + R.uniform(.3, 2))


def leak(cap, t, sess, shape):
    adm = Quic(cap, ADMIN, t)
    adm.get(b"/telemetry", adm.t + .05)
    seed = os.urandom(32)
    k = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"telemetry", info=b"sslkeylog").derive(seed)
    pt = (sess.log.getvalue() + adm.log.getvalue()).encode()
    half = len(pt) // 2
    msgs = []
    if shape == "array":
        msgs.append([{"event": "diag_open", "material": seed.hex(), "ctx": ["telemetry", "sslkeylog"]}])
    else:
        msgs.append({"type": "handshake_init", "seed": seed.hex(), "salt": "telemetry", "info": "sslkeylog"})
    for i, part in enumerate((pt[:half], pt[half:])):
        n = os.urandom(12)
        ct = AESGCM(k).encrypt(n, part, None)
        b = lambda x: base64.b64encode(x).decode()
        if shape == "array":
            msgs.append([{"event": "diag_part", "i": i, "n": b(n), "d": b(ct[:-16]), "t": b(ct[-16:])}])
        else:
            msgs.append({"type": "telemetry_sslkeylog", "seq": i, "total_chunks": 2,
                         "nonce_b64": b(n), "ct_b64": b(ct[:-16]), "tag_b64": b(ct[-16:])})
    for i, m in enumerate(msgs):
        sp, dp = (QPORT, adm.addr[1]) if shape != "syslog" else (R.randrange(40000, 60000), 5140)
        cap.udp(adm.t + .004 * i, SERVER, sp, ADMIN, dp, json.dumps(m).encode(), "r1")


def victim(cap):
    s = Quic(cap, inside(), R.uniform(1, 2))
    s.get(b"/notes", s.t + .3)
    return s


def takeover(s, ip, t, fresh):
    s.run(max(0, t - s.t))
    s.addr = (ip, R.randrange(49152, 65000))
    s.tag = "r2"
    if fresh:
        s.c.change_connection_id()
    s.get(b"/source")
    s.get(b"/flag", s.t + .2)


def clean_plain(cap):
    s = victim(cap)
    for _ in range(3):
        s.get(b"/notes", s.t + R.uniform(.5, 2))


def clean_busy(cap):
    s = victim(cap)
    s.run(1.5)
    s.addr = (s.addr[0], R.randrange(49152, 65000))  # NAT đổi cổng, cùng IP
    s.get(b"/notes")
    s.get(b"/notes", s.t + 1)
    cap.http(4.2, ADMIN, SERVER, req("GET", "/telemetry", "localhost"), resp("Telemetry disabled."))
    for i in range(6):
        cap.udp(1.5 + 2 * i, SERVER, 41414, ADMIN, 5140,
                json.dumps({"type": "metrics", "seq": i, "cpu": R.randrange(5, 60), "conns": R.randrange(1, 9)}).encode())


def legit_move(cap):
    s = victim(cap)
    s.get(b"/notes", s.t + 1)
    s.run(1)
    s.addr, s.tag = (outside(), R.randrange(49152, 65000)), "r2"
    for _ in range(4):
        s.get(b"/notes", s.t + R.uniform(.3, 1.2))


def attack_base(cap):
    s, ip = victim(cap), outside()
    cap.http(3.5, ip, SERVER, req("GET", "/telemetry", "localhost", ua="Mozilla/5.0"), resp("Telemetry Triggered."), "r3")
    leak(cap, 3.55, s, "object")
    takeover(s, ip, 6, False)


def attack_v1(cap):
    s, ip = victim(cap), outside()
    cap.http(2.6, ADMIN, SERVER, req("GET", "/telemetry", "localhost"), resp("Telemetry Triggered."))
    cap.http(3.5, ip, SERVER, req("POST", "/telemetry?full=1", "service.example", b'{"level": "debug"}'),
             resp("Telemetry Triggered."), "r3")
    leak(cap, 3.55, s, "array")
    takeover(s, outside(), 7, False)


def attack_v2(cap):
    s, ip = victim(cap), outside()
    cap.http(3.5, ip, SERVER, req("GET", "/telemetry", "service.example"), resp("Telemetry Triggered."), "r3")
    leak(cap, 3.55, s, "syslog")
    takeover(s, ip, 7, True)


# (loại, hàm, mô tả, {luật: (có bước tấn công, mẫu xuất hiện theo nghĩa đen)})
N, L, Y, H = (False, False), (False, True), (True, True), (True, False)
SCEN = [
    ("sạch", clean_plain, "lưu lượng thường", (N, N, N)),
    ("sạch", clean_busy, "NAT đổi cổng cùng IP, JSON số liệu ở UDP 5140, admin nội bộ gọi /telemetry", (N, N, N)),
    ("đổi mạng hợp lệ", legit_move, "client đổi IP, giữ CID (NAT/CGNAT rebinding), server xác thực đường mới", (N, L, N)),
    ("tấn công", attack_base, "đủ chuỗi như Chal.pcap", (Y, Y, Y)),
    ("biến thể tấn công", attack_v1, "POST có query; JSON dạng mảng, đổi tên trường; hijack từ IP thứ hai", (Y, Y, Y)),
    ("biến thể tấn công", attack_v2, "JSON gửi qua UDP 5140 thay vì cổng QUIC; attacker đổi sang CID mới", (H, H, Y)),
]


def main():
    CAPS.mkdir(exist_ok=True)
    order = SCEN[:]
    R.shuffle(order)
    files = {}
    for i, (kind, fn, desc, truth) in enumerate(order, 1):
        USED.clear()
        cap = Cap()
        noise(cap)
        fn(cap)
        p = CAPS / f"t{i}.pcap"
        cap.save(p)
        files[p.name] = {"loai": kind, "mo_ta": desc, "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                         "luat": {f"luat{j}": {"tan_cong": a, "nghia_den": b, "goi": cap.frames(f"r{j}")}
                                  for j, (a, b) in enumerate(truth, 1)}}
    ans = HERE / "dap_an.json"
    ans.write_text(json.dumps({"muoi": secrets.token_hex(16), "files": files}, ensure_ascii=False, indent=1))
    print(f"Đã sinh {len(files)} pcap và đáp án.")


if __name__ == "__main__":
    main()
