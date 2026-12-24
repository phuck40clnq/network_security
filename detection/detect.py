#!/usr/bin/env python3
"""Phát hiện dấu hiệu tấn công kiểu Quick Mistake mà không cần khóa.

Phần khung (đọc pcap, in và lưu kết quả) do AI viết. Ba hàm luật do người dùng tự viết.

Chạy từ thư mục gốc dự án:
    python3 -I detection/detect.py                    # mọi file trong detection/captures/
    python3 -I detection/detect.py duong/dan/x.pcap   # một file khác, không ghi results.json
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TSHARK = shutil.which("tshark") or "/usr/local/bin/tshark"

# Bối cảnh mạng, giống Chal.pcap
SERVER = "203.0.113.100"
QUIC_PORT = 4433
INTERNAL_NET = "198.51.100.0/24"  # dải nội bộ; module ipaddress có sẵn trong Python

# khóa trong dict -> trường tshark. Cần thêm trường nào thì thêm vào đây.
FIELDS = {
    "frame": "frame.number",
    "time": "frame.time_relative",
    "src": "ip.src",
    "dst": "ip.dst",
    "udp_sport": "udp.srcport",
    "udp_dport": "udp.dstport",
    "udp_payload": "udp.payload",
    "dcid": "quic.dcid",
    "scid": "quic.scid",
    "http_method": "http.request.method",
    "http_uri": "http.request.uri",
    "http_host": "http.host",
}


def read_packets(pcap):
    """Trả về danh sách gói, mỗi gói là một dict với các khóa trong FIELDS.

    frame, udp_sport, udp_dport: int hoặc None    time: float
    udp_payload: bytes (rỗng nếu không có)        dcid, scid: danh sách chuỗi hex (có thể rỗng)
    các khóa còn lại: chuỗi (rỗng nếu không có)
    """
    cmd = [TSHARK, "-r", str(pcap), "-T", "fields", "-E", "separator=/t"]
    for field in FIELDS.values():
        cmd += ["-e", field]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    packets = []
    for line in out.splitlines():
        p = dict(zip(FIELDS, line.split("\t")))
        for k in ("frame", "udp_sport", "udp_dport"):
            p[k] = int(p[k]) if p[k] else None
        p["time"] = float(p["time"])
        p["udp_payload"] = bytes.fromhex(p["udp_payload"])
        for k in ("dcid", "scid"):
            p[k] = [c for c in p[k].split(",") if c]
        packets.append(p)
    return packets


# ---------------------------------------------------------------------------
# BA LUẬT: bạn tự viết.
# Mỗi hàm nhận danh sách gói và trả về danh sách cảnh báo, mỗi cảnh báo là
#     {"frame": <số gói>, "ly_do": "<một câu>"}
# Không có gì đáng ngờ thì trả về []. Để None nghĩa là chưa viết.
# ---------------------------------------------------------------------------

def luat1(packets):
    """JSON rõ trên cổng QUIC."""
    # TODO: tự viết
    return None


def luat2(packets):
    """Một connection ID xuất hiện từ hai IP."""
    # TODO: tự viết
    return None


def luat3(packets):
    """/telemetry được gọi từ bên ngoài."""
    # TODO: tự viết
    return None


RULES = {"luat1": luat1, "luat2": luat2, "luat3": luat3}


def main():
    given = [Path(a) for a in sys.argv[1:]]
    pcaps = given or sorted((HERE / "captures").glob("*.pcap"))
    results = {}
    for pcap in pcaps:
        packets = read_packets(pcap)
        print(f"\n== {pcap.name} ({len(packets)} gói)")
        results[pcap.name] = {}
        for name, rule in RULES.items():
            alerts = rule(packets)
            results[pcap.name][name] = alerts
            if alerts is None:
                print(f"  {name}: chưa viết")
            elif not alerts:
                print(f"  {name}: im lặng")
            else:
                print(f"  {name}: {len(alerts)} cảnh báo")
                for a in alerts[:5]:
                    print(f"     gói {a['frame']}: {a['ly_do']}")
                if len(alerts) > 5:
                    print(f"     ... và {len(alerts) - 5} cảnh báo nữa")
    if not given:
        out = HERE / "results.json"
        out.write_text(json.dumps(results, ensure_ascii=False, indent=1) + "\n")
        print(f"\nĐã ghi {out}")


if __name__ == "__main__":
    main()
