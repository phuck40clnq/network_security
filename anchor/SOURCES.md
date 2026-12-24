# Nguồn các bài CTF (dùng cho mục Tài liệu tham khảo, chuẩn IEEE)

## Học song song, không đưa vào báo cáo (từ 24/12/2026; từng là bài chính 16–24/12): myTLS, Google CTF 2023, Crypto
- Mô tả đề: "I implemented my own mTLS. It supports forward secrecy and it should be faster than yours!"
- CTFtime: task #25715 https://ctftime.org/task/25715 (197 điểm); sự kiện #1929 https://ctftime.org/event/1929 , **rating weight 99,74** (tra 16/12/2026).
- File đề: `05_mytls/` (8 file). Tải 16/12/2026 từ bản lưu https://github.com/sajjadium/ctf-archives/tree/main/ctfs/GoogleCTF/2023/crypto/myTLS (HTTP 200); `server.py` và 5 file `.pem` **khớp từng byte** với repo chính thức https://github.com/google/google-ctf/tree/main/2023/quals/crypto-mytls/challenge . Giấy phép Apache 2.0.
- Lab cục bộ: `../lab/mytls/` (`./run.sh`). Khóa riêng server + flag giả nằm trong `../lab/mytls/secret_KHONG_MO/` (gitignore).
- ⚠️ **Chưa giải. Không mở:** `README.md`, `client.py` (là lời giải), `solution/`, `metadata.yaml` của repo Google; `solve-mtls.py` ở các bản lưu; writeup trên CTFtime. Khi đã đọc thứ gì thì ghi vào logbook.
- Lý do chọn: logbook Phiên 7 (16/12/2026); 2 subagent độc lập cùng chọn.

## Dự phòng cho myTLS: mom can we have AES, UIUCTF 2022, Crypto
- CTFtime: task #23144 https://ctftime.org/task/23144 ; sự kiện weight 34,64 (theo subagent, chưa tự kiểm).
- File (theo subagent, HTTP 200): `server.py` 2.609 B, `client.py` 2.832 B trên 2022.uiuc.tf; bản chính thức ở repo sigpwny/UIUCTF-2022-Public. **Chưa tải, chưa đọc.**
- Chỉ dùng nếu hết 20/12/2026 chưa giải được myTLS.

## ⭐ Challenge chính của báo cáo (chốt lại 24/12/2026): Quick Mistake, niteCTF 2025, Forensics, tác giả kafka
- Mô tả đề + hash: `03_quick_mistake/DESCRIPTION.md`
- File: `03_quick_mistake/Chal.pcap`, tải từ https://github.com/Cryptonite-MIT/niteCTF-2025 (forensics/quick_mistake/), HTTP 200 ngày 06/12/2026
- SHA-256: `0d845aa360ff33114860012cfe829fd68e454d885f23611201588b93a4c5b38c`
- **Đã giải xong 10/12/2026** (flag: `evidence/03_flag.txt`; script: `scripts/03_*.py`).
- Writeup chính thức = README.md cùng thư mục, https://github.com/Cryptonite-MIT/niteCTF-2025/tree/main/forensics/quick_mistake . **Đã đọc 10/12/2026** (kèm `solve_decrypt.py`), sau khi tự giải tới vế 2 và tìm sạch pcap; chỉ dùng cho **cách ghép flag** `nite{IP_CID_token}` (logbook Phiên 5, 11:01). Lưu ý khi trích dẫn: writeup gọi `2457ce19cb87e0eb` là "attacker SCID", thực ra là SCID của client .10 bị attacker dùng lại. Writeup khác: acergion.github.io (chưa đọc).
- Lý do chọn thay ssleepy: ssleepy giải 10–15 phút, quá nhẹ cho đồ án 2 tháng; Quick Mistake ~4 chặng, TLS 1.3/QUIC hiện đại, đúng trục "quản lý bí mật".
- CTFtime: sự kiện niteCTF 2025 https://ctftime.org/event/2851 , weight 39,87 (tra 07/12 và 10/12/2026). **Không có trang task riêng**: trang tasks của sự kiện trống (task trên CTFtime do người chơi tự thêm khi đăng writeup), chỉ có một mục "All official writeups along with source code" https://ctftime.org/task/31704 . Khi trích dẫn: trang sự kiện CTFtime + repo GitHub chính thức.

## ❌ Đã bỏ (16/12/2026): Brainwallet ("Trust your Brainwallet to VapeCoinIO"), SwampCTF 2019, Cryptography, 495 điểm
- Bỏ vì: lời giải ngắn, lại là thêm một bài giải mã pcap trùng kiểu Quick Mistake; không còn làm dự phòng (logbook Phiên 7).
- 08/12/2026: đã tải sẵn, **để dự phòng**. Đồ án theo phương án (ii) của đề: một bài khó (Quick Mistake) + tùy biến. Chỉ thêm Brainwallet nếu Quick Mistake hóa ra quá nhẹ (tự giải xong trong khoảng 2 giờ).
- Mô tả đề + hash: `04_brainwallet/DESCRIPTION.md`
- File: `04_brainwallet/transcript.pcapng`, tải từ https://github.com/ufsit/SwampCTF-2019-Challenges (crypto/crypto1/attachments/), HTTP 200 ngày 08/12/2026
- SHA-256: `094afdfeab4b7ec3e658a56e000bdaa60b864b983ca5a68c0cd01c00f59e7162`
- CTFtime: task #8087 https://ctftime.org/task/8087 (495 điểm) ; sự kiện #779 https://ctftime.org/event/779 , rating weight 22,35 (tra 10/12/2026) ; tag `diffie-hellman`, `crypto`, `wireshark`; 1 writeup của đội b01lers (chưa đọc).
- Vì sao đáng giữ làm dự phòng: tác giả xếp medium/hard; không có khóa nào bị lộ trong pcap, phải tự phá tham số trao đổi khóa yếu, nên bổ sung đúng mảnh còn thiếu giữa ssleepy (lộ khóa dài hạn) và Quick Mistake (lộ khóa phiên). Repo có mã nguồn server (`src/api/`, `srv.sh`) và hai bộ tham số `weak.pem` / `strong.pem` nên dựng lại được môi trường gốc để tùy biến.
- ⚠️ `README.md` của repo ghi flag ngay đầu (AI đã lỡ thấy 08/12, không tiết lộ). `src/solver.go`, `src/README.md`, các `.pem` = lời giải/khóa: chỉ mở sau khi tự giải.

## Đã cân nhắc, không chọn
- Square CTF 2022 "Hard Copy" (300đ): sinh khóa RSA lỗi + IPP. Bỏ vì lệch sang Crypto/code review.

> Quy tắc: tự giải trước, chỉ mở writeup khi kẹt. Khi đã đọc writeup thì ghi vào logbook
> là đã đọc đoạn nào, rồi trích dẫn trong báo cáo và diễn đạt lại bằng lời của mình.

## Dữ liệu kiểm thử cho script phát hiện: Sharing Files and Passwords, MetaCTF CyberGames 2021, 150 điểm
- Mô tả đề: "FTP servers are made to share files, but if its communications are not encrypted,
  it might be sharing passwords as well. The password in [this pcap] to get the flag"
- File: `01_metactf_ftp/ftp_challenge.pcapng`
  - Tải từ: https://metaproblems.com/2dd6443361555f266a8c2f54c50d01e9/ftp_challenge.pcapng (06/12/2026, HTTP 200)
  - SHA-256: `82f1602348019f94d22c61295527dbfa012ae842932bd5b06a5fa3aca87d1810`
- Writeup: team23ctf, CTFtime writeup #31675, https://ctftime.org/writeup/31675
  (bản gốc: https://github.com/team23ctf/writeups/tree/main/metactf2021)

## Bài nền (mốc so sánh: lộ khóa RSA dài hạn, không có forward secrecy) + dữ liệu kiểm thử: ssleepy, TJCTF 2018, Forensics, 70 điểm, 123 đội giải
- Mô tả đề: "I found this super suspicious transmission lying around on the floor. What could be in it?"
- File: `02_ssleepy/ssleepy.pcapng`
  - Link gốc `static.tjctf.org/...` đã chết (DNS không còn).
  - Tải từ bản lưu: https://github.com/zst-ctf/tjctf-2018-writeups (Solved/Ssleepy/), giữ nguyên tên file gốc.
  - Đối chiếu bản thứ hai: https://github.com/victerymars/TJCTF_2018 (Ssleepy/), hash trùng khớp.
  - SHA-256: `99870da89e552d13905dbff3fe0543ca336c4c425cb723e3f4b6c0e91a6e23e7`, **trùng với tiền tố
    trong tên file gốc của ban tổ chức**, nên đây là file nguyên bản.
- Writeup: Maki (team Aperi'Kube), http://www.aperikube.fr/docs/tjctf_2018/ssleepy/ ;
  CTFtime writeup #10689, task #6408, sự kiện #660.

## Đã loại
| Bài | Lý do |
|---|---|
| Backup, CyberSecurityRumble Quals 2023 | Không tìm thấy file pcap còn tải được (repo writeup trả 404) |
| The Cat, X-MAS CTF 2020 | Không còn `logs.pcapng` (site gốc chết, repo writeup chỉ có file đã trích) |
| Contact Us, CSAW 2021 | Chỉ là tham khảo; trang writeup có chèn lệnh nhắm vào AI |
