# scripts/

## Chuẩn bị (một lần, từ thư mục gốc dự án)

```sh
python3 -m venv .venv
.venv/bin/python -m pip install cryptography    # đã chạy với cryptography 51.0.1, Python 3.13
```

`03_solve.py` cần thêm `tshark` (Wireshark 4.x). Nếu máy báo không thấy: `export PATH=/usr/local/bin:$PATH`.

## Script

| Script | Làm gì | Ai viết | Chạy (từ thư mục gốc dự án) |
|---|---|---|---|
| `03_solve.py` | Quick Mistake: một lệnh từ `Chal.pcap` ra flag. Seed, khóa, token và connection ID đều đọc từ pcap; khuôn `nite{IP_CID_token}` lấy từ writeup | AI (24/12), gộp logic hai script dưới | `.venv/bin/python -I scripts/03_solve.py --expect evidence/03_flag.txt` |
| `03_decrypt_telemetry_keylog.py` | Quick Mistake: HKDF(seed, salt="telemetry", info="sslkeylog") → AES-GCM, giải 2 mảnh keylog trong telemetry (gói 182/184), thử lần lượt tối đa 6 tổ hợp tham số và dừng ở tổ hợp đúng, ghi file keylog NSS | Người dùng + AI khác (09/12); AI sửa đường dẫn ghi file khi dọn (10/12) | `.venv/bin/python -I scripts/03_decrypt_telemetry_keylog.py [đường_dẫn_ra]` (mặc định `evidence/03_sslkeylog_recovered.txt`) |
| `03_decrypt_flag_token.py` | Quick Mistake: giải token Fernet của `/flag` bằng `AES_FLAG_KEY` | Người dùng (tra tài liệu + AI khác hỏi chung về Fernet, 10/12) | `env $(cat evidence/03_app/.env \| xargs) .venv/bin/python -I scripts/03_decrypt_flag_token.py` |
| `chup_anh.sh` | Chạy lại 5 bước chính, dừng ở mỗi bước để tự chụp màn hình | AI (30/12) | `bash scripts/chup_anh.sh` |

Kiểm lại 24/12/2026: cả ba script chạy được; keylog giống từng byte và flag khớp với `evidence/`.

Ghi chú: chạy với `-I` để Python không nạp module lạ từ thư mục hiện tại; không đặt script trong thư mục giải nén từ dữ liệu bị đánh cắp (`evidence/03_app/`).
