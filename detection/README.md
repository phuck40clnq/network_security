# detection/ – thử mù script phát hiện

**Ai làm gì:** pcap mô phỏng, đáp án, khung `detect.py` và `score.py` do AI (Claude) tạo ngày 24/12/2026. Ba luật trong `detect.py` và phần dự đoán bên dưới do người dùng tự viết.

**Đáp án có trước khi viết luật.** SHA-256 của `detection/KHONG_MO/dap_an.json`:

`e775990faaea460d69ac448268a5022bd10361c6abca4e12f2a60ee702e656a7`

File đáp án có một chuỗi ngẫu nhiên bên trong, nên không thể đoán nội dung từ mã băm. Thư mục `KHONG_MO/` không được commit. **Đừng mở nó trước bước 5.**

## Bộ thử

`captures/t1.pcap` đến `t6.pcap`, thứ tự xáo ngẫu nhiên. Trong đó có đủ bốn loại, mỗi loại ít nhất một file: sạch, tấn công, biến thể tấn công, đổi mạng hợp lệ.

| Vai trò | Địa chỉ |
|---|---|
| Server | `203.0.113.100`: QUIC ở UDP 4433, HTTP thường ở TCP 80 |
| Dải nội bộ | `198.51.100.0/24`, máy admin là `198.51.100.5` |
| Bên ngoài | mọi địa chỉ còn lại |

## Các bước

1. Chạy `python3 -I detection/detect.py` để xem khung hoạt động. Cả ba luật sẽ báo "chưa viết".
2. Viết từng hàm `luat1`, `luat2`, `luat3`. Thử trên file gốc trước, vì bạn đã biết rõ nó:
   `python3 -I detection/detect.py anchor/03_quick_mistake/Chal.pcap`
3. Điền bảng dự đoán bên dưới rồi commit, **trước khi** chạy trên `captures/`.
4. Chạy `python3 -I detection/detect.py`. Kết quả ghi vào `detection/results.json`. Chạy `python3 -I detection/score.py` để kiểm định dạng (chưa lộ đáp án). Commit kết quả.
5. Chạy `python3 -I detection/score.py --mo` để chấm. Từ lúc này bộ thử không còn mù. Nếu sửa luật sau đó, ghi kết quả mới thành lần chạy riêng, không thay lần đầu.

## Định dạng kết quả

Mỗi luật trả về một danh sách cảnh báo. Danh sách rỗng nghĩa là im lặng, `None` nghĩa là chưa viết.

```json
{"t1.pcap": {"luat1": [{"frame": 123, "ly_do": "một câu nói vì sao"}], "luat2": [], "luat3": []}}
```

Cách chấm, theo từng cặp file và luật:

| Kết quả | Nghĩa |
|---|---|
| bắt đúng | file có bước tấn công ứng với luật, và ít nhất một cảnh báo trỏ đúng gói |
| BỎ SÓT | có bước tấn công nhưng luật im lặng |
| BÁO NHẦM | luật kêu dù không có bước tấn công ứng với nó |
| SAI GÓI | có bước tấn công, luật có kêu nhưng không cảnh báo nào trỏ đúng gói |
| im đúng | không có bước tấn công, luật im lặng |

## Dự đoán của tôi (điền trước khi chạy trên captures/)

Ngày giờ:

| Luật | Sẽ bắt được gì? | Có thể bỏ sót khi nào? | Có thể báo nhầm khi nào? |
|---|---|---|---|
| 1. JSON rõ trên cổng QUIC | | | |
| 2. Một connection ID từ hai IP | | | |
| 3. `/telemetry` gọi từ bên ngoài | | | |

## Kết quả và giải thích (điền sau khi chấm)

| Luật | Bắt đúng | Bỏ sót | Báo nhầm | Vì sao |
|---|---|---|---|---|
| 1 | | | | |
| 2 | | | | |
| 3 | | | | |

## Giới hạn

- Đây là lưu lượng mô phỏng, không phải bắt từ mạng thật. Gói QUIC do thư viện aioquic sinh trong bộ nhớ, còn gói HTTP, DNS và độ trễ là dựng.
- Bộ thử nhỏ, nên kết quả cho biết luật đúng sai ở tình huống nào chứ không cho tỉ lệ phát hiện đáng tin.
- AI tạo cả bộ thử lẫn đáp án, nên bộ thử chỉ phủ những tình huống AI nghĩ ra.
