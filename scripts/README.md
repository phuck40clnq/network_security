# scripts/

| Script | Làm gì | Ai viết | Chạy (từ thư mục gốc dự án) |
|---|---|---|---|
| `03_decrypt_telemetry_keylog.py` | Quick Mistake: HKDF(seed, salt="telemetry", info="sslkeylog") → AES-GCM, giải 2 mảnh keylog trong telemetry (gói 182/184), thử 6 tổ hợp tham số, ghi file keylog NSS | Người dùng + AI khác (09/12); AI sửa đường dẫn ghi file khi dọn (10/12) | `python3 -I scripts/03_decrypt_telemetry_keylog.py [đường_dẫn_ra]` (mặc định `evidence/03_sslkeylog_recovered.txt`) |
| `03_decrypt_flag_token.py` | Quick Mistake: giải token Fernet của `/flag` bằng `AES_FLAG_KEY` | Người dùng (tra tài liệu + AI khác hỏi chung về Fernet, 10/12) | `env $(cat evidence/03_app/.env \| xargs) python3 -I scripts/03_decrypt_flag_token.py` |

Ghi chú: chạy với `-I` để Python không nạp module lạ từ thư mục hiện tại; không đặt script trong thư mục giải nén từ dữ liệu bị đánh cắp (`evidence/03_app/`).
