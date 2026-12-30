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
    """Tìm những gói mang JSON đọc được trên cổng QUIC.

    Vì sao đáng ngờ:
        Sau bắt tay, QUIC mã hóa nội dung. Nội dung đọc được ngay trên cổng này
        nghĩa là có dữ liệu bị gửi ra mà không được QUIC bảo vệ.

    Làm với cái gì (đầu vào):
        packets: danh sách mọi gói trong pcap. Mỗi gói p là một dict, luật này cần:
            p["frame"]        số thứ tự gói, ví dụ 179
            p["udp_sport"]    cổng gửi, ví dụ 4433 (None nếu không phải UDP)
            p["udp_dport"]    cổng nhận, ví dụ 50003
            p["udp_payload"]  nội dung gói dạng bytes, ví dụ b'{"type": "handshake_init", ...'
        QUIC_PORT: số 4433, khai báo ở đầu file.

    Trả về cái gì (đầu ra):
        Danh sách cảnh báo, ví dụ [{"frame": 179, "ly_do": "một câu giải thích"}].
        Không thấy gì thì trả về [].
    """
    canh_bao = []            # cuốn sổ, lúc đầu trống
    for p in packets:        # xem lần lượt từng gói
        if p["udp_sport"] != QUIC_PORT and p["udp_dport"] != QUIC_PORT:
            continue
        if not p["udp_payload"]:
            continue
        try:
            data = json.loads(p["udp_payload"].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(data, (dict, list)):
            canh_bao.append({
                "frame": p["frame"],
                "ly_do": f"Gói trên cổng {QUIC_PORT} mang nội dung JSON không mã hóa.",
            })
    return canh_bao          # nộp sổ


def luat2(packets):
    """Tìm connection ID (CID) được dùng từ hai địa chỉ IP khác nhau.

    Vì sao đáng ngờ:
        CID là "tên" của một kết nối QUIC. Cùng một tên mà người gửi đổi IP thì có thể
        kết nối đã bị người khác dùng tiếp.

    Làm với cái gì (đầu vào):
        packets: danh sách mọi gói. Luật này cần:
            p["frame"]  số thứ tự gói
            p["src"]    IP gửi, ví dụ "198.51.100.10"
            p["dst"]    IP nhận
            p["dcid"]   danh sách CID của bên nhận, ví dụ ["d9cb957fd807846c"], có thể rỗng
            p["scid"]   danh sách CID của bên gửi, có thể rỗng
        SERVER: IP của server, khai báo ở đầu file.

    Trả về cái gì (đầu ra):
        Danh sách cảnh báo, cùng dạng với luat1.
    """
    canh_bao = []
    cid_owner = {}  # cid -> IP client đầu tiên đã dùng nó
    for p in packets:
        if not p["src"] or p["src"] == SERVER:
            continue
        for cid in p["dcid"] + p["scid"]:
            if cid not in cid_owner:
                cid_owner[cid] = p["src"]
            elif cid_owner[cid] != p["src"]:
                canh_bao.append({
                    "frame": p["frame"],
                    "ly_do": f"CID {cid} của {cid_owner[cid]} bị IP khác ({p['src']}) dùng lại.",
                })
                break
    return canh_bao


def luat3(packets):
    """Tìm request HTTP gọi /telemetry từ máy ngoài mạng nội bộ.

    Vì sao đáng ngờ:
        /telemetry là chức năng quản trị. Người ngoài gọi được nó thì họ kích hoạt được
        việc server gửi dữ liệu nhạy cảm đi.

    Làm với cái gì (đầu vào):
        packets: danh sách mọi gói. Luật này cần:
            p["frame"]        số thứ tự gói, ví dụ 161
            p["src"]          IP gửi, ví dụ "192.0.2.66"
            p["http_method"]  ví dụ "GET" (chuỗi rỗng nếu gói không phải request HTTP)
            p["http_uri"]     đường dẫn được gọi, ví dụ "/telemetry"
        INTERNAL_NET: dải IP nội bộ, khai báo ở đầu file.

    Trả về cái gì (đầu ra):
        Danh sách cảnh báo, cùng dạng với luat1.
    """
    import ipaddress

    canh_bao = []
    net = ipaddress.ip_network(INTERNAL_NET)
    for p in packets:
        if not p["http_method"]:
            continue
        if p["http_uri"].split("?")[0] != "/telemetry":
            continue
        if not p["src"]:
            continue
        if ipaddress.ip_address(p["src"]) not in net:
            canh_bao.append({
                "frame": p["frame"],
                "ly_do": f"IP ngoài mạng nội bộ ({p['src']}) gọi {p['http_uri']}.",
            })
    return canh_bao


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
