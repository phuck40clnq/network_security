#!/usr/bin/env python3
"""So detection/results.json với đáp án (AI viết).

    python3 -I detection/score.py        # chỉ kiểm định dạng và mã băm, KHÔNG lộ đáp án
    python3 -I detection/score.py --mo   # mở đáp án và chấm; chỉ chạy khi đã xong cả ba luật
"""
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RULES = ("luat1", "luat2", "luat3")


def check_results(results, names):
    problems = []
    for name in names:
        for rule in RULES:
            alerts = results.get(name, {}).get(rule)
            if alerts is None:
                problems.append(f"{name}/{rule}: chưa có kết quả")
            elif not all(isinstance(a, dict) and isinstance(a.get("frame"), int) and a.get("ly_do") for a in alerts):
                problems.append(f"{name}/{rule}: mỗi cảnh báo cần 'frame' (số nguyên) và 'ly_do'")
    return problems


def verdict(alerts, truth):
    """tan_cong: file có bước tấn công ứng với luật này. goi: các gói thuộc sự kiện đó."""
    if not truth["tan_cong"]:
        return "BÁO NHẦM" if alerts else "im đúng"
    if not alerts:
        return "BỎ SÓT"
    return "bắt đúng" if {a["frame"] for a in alerts} & set(truth["goi"]) else "SAI GÓI"


def main():
    raw = (HERE / "KHONG_MO" / "dap_an.json").read_bytes()
    published = re.search(r"\b[0-9a-f]{64}\b", (HERE / "README.md").read_text()).group()
    if hashlib.sha256(raw).hexdigest() != published:
        sys.exit("Mã băm đáp án KHÁC giá trị trong README.md: đáp án đã bị đổi, dừng.")
    print("Mã băm đáp án khớp README.md.")

    files = json.loads(raw)["files"]
    for name, f in files.items():
        if hashlib.sha256((HERE / "captures" / name).read_bytes()).hexdigest() != f["sha256"]:
            sys.exit(f"{name} đã bị đổi so với lúc sinh, dừng.")

    path = HERE / "results.json"
    if not path.exists():
        sys.exit("Chưa có results.json. Chạy detect.py trước.")
    results = json.loads(path.read_text())
    problems = check_results(results, files)
    if problems:
        sys.exit("Chưa chấm được:\n  " + "\n  ".join(problems))
    print("Kết quả đủ và đúng định dạng.")
    if "--mo" not in sys.argv[1:]:
        print("Thêm --mo để mở đáp án. Mở rồi thì lần thử không còn mù nữa.")
        return

    count = {r: {} for r in RULES}
    print(f"\n{'File':<9}{'Loại':<20}" + "".join(f"{r:<12}" for r in RULES))
    for name, f in files.items():
        row = []
        for r in RULES:
            v = verdict(results[name][r], f["luat"][r])
            count[r][v] = count[r].get(v, 0) + 1
            row.append(v)
        print(f"{name:<9}{f['loai']:<20}" + "".join(f"{v:<12}" for v in row))
    print("\nTổng theo luật:")
    for r in RULES:
        print(f"  {r}: " + ", ".join(f"{k} {n}" for k, n in sorted(count[r].items())))
    print("\nMỗi file là gì, và mẫu của từng luật có xuất hiện theo nghĩa đen không:")
    for name, f in files.items():
        lit = ", ".join(f"{r} {'có' if f['luat'][r]['nghia_den'] else 'không'}" for r in RULES)
        print(f"  {name}: {f['mo_ta']}\n      {lit}")


if __name__ == "__main__":
    main()
