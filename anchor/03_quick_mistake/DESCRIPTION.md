# Quick Mistake – niteCTF 2025 (forensics), author: kafka

> Our internal service recently reported abnormal and inconsistent behavior. It is suspected that our network might have been compromised. It is also suspected that the attacker may have used the admin telemetry to their advantage. A packet capture taken during the incident window has been provided. Figure out what has been compromised and what internal data the attacker gained access to.

Tạm dịch: Dịch vụ nội bộ gần đây hoạt động bất thường, không nhất quán; nghi mạng đã bị xâm nhập, và kẻ tấn công có thể đã lợi dụng tính năng telemetry của admin (dữ liệu đo đạc/giám sát hệ thống tự gửi về). Đề cho file bắt gói trong khoảng thời gian xảy ra sự cố. Nhiệm vụ: tìm ra cái gì đã bị xâm phạm và kẻ tấn công đã lấy được dữ liệu nội bộ nào.
Flag dạng `nite{...}`.

Handout: `Chal.pcap` (74,023 byte)
SHA-256: `0d845aa360ff33114860012cfe829fd68e454d885f23611201588b93a4c5b38c`
Nguồn: https://github.com/Cryptonite-MIT/niteCTF-2025/tree/main/forensics/quick_mistake

⚠️ Thư mục nguồn có README.md (writeup chính thức), solve_decrypt.py, recovered_sslkeylog.txt = LỜI GIẢI. Không mở khi chưa tự giải xong.

✅ Đã giải xong 10/12/2026 (logbook Phiên 5). Writeup chính thức đã đọc sau khi giải tới vế 2, chỉ dùng cho cách ghép flag.
