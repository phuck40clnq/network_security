# detection/ – thử mù một phần script phát hiện

**Ai làm gì:** pcap mô phỏng, đáp án, khung `detect.py` và `score.py` do AI (Claude) tạo ngày 24/12/2026. Ba luật dựa trên dấu hiệu từ quá trình điều tra của người dùng, trong đó người dùng tự tìm ra connection ID bị dùng lại, sau gợi ý so các ID; Claude gợi ý làm script phát hiện từ các dấu hiệu đó. **Code của ba luật do một AI khác viết**, sau gợi ý của Claude; Claude viết vòng lặp ngoài của `luat1`. AI kia không đọc đáp án (theo lời người dùng). Người dùng đã đọc lại code và hiểu cách nó chạy (theo lời người dùng). Các dòng "người dùng tự viết" và "bạn tự viết" trong `detect.py` có từ khi tạo khung và **không còn đúng**; file được giữ nguyên để mã băm khớp với lần chạy.

**Đáp án có trước khi viết luật.** SHA-256 của `detection/KHONG_MO/dap_an.json`:

`e775990faaea460d69ac448268a5022bd10361c6abca4e12f2a60ee702e656a7`

File đáp án có một chuỗi ngẫu nhiên bên trong, nên không thể đoán nội dung từ mã băm. Thư mục `KHONG_MO/` được giữ kín tới khi chạy xong ngày 30/12/2026, giờ đã mở.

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

## Dự đoán trước khi chạy

Không có. Người dùng bỏ qua bước này để kịp hạn nộp, nên không thể so kết quả với dự đoán.

## Kết quả lần chạy đầu (30/12/2026, Claude chạy, luật không sửa sau đó)

Đầu ra đầy đủ và mã băm của `detect.py`: `evidence/04_detection_blind_run.txt`.

| Luật | Bắt đúng | Bỏ sót | Báo nhầm | Vì sao (Claude soạn) |
|---|---|---|---|---|
| 1 | t5, t6 | t2 | không | t2 gửi keylog qua UDP 5140, luật chỉ xem cổng 4433 |
| 2 | t5, t6 | t2 | t3 | t2 dùng connection ID mới, cấp trong gói mã hóa nên không nối được hai nửa kết nối. t3 là người dùng thật bị NAT đổi IP |
| 3 | t2, t5, t6 | không | không | cả ba cuộc tấn công mô phỏng đều bắt đầu bằng HTTP rõ từ bên ngoài |

## Giới hạn

- Đây là lưu lượng mô phỏng, không phải bắt từ mạng thật. Gói QUIC do thư viện aioquic sinh trong bộ nhớ, còn gói HTTP, DNS và độ trễ là dựng.
- Bộ thử nhỏ, nên kết quả cho biết luật đúng sai ở tình huống nào chứ không cho tỉ lệ phát hiện đáng tin.
- AI tạo cả bộ thử lẫn đáp án, nên bộ thử chỉ phủ những tình huống AI nghĩ ra.
- Trong lúc gợi ý luật 1, Claude có hỏi "nếu kẻ tấn công đổi tên trường thì sao". t6 có đúng tình huống này, nên kết quả luật 1 trên t6 không hoàn toàn mù.
