# Trust your Brainwallet to VapeCoinIO ("Brainwallet") – SwampCTF 2019 (Cryptography, 495 điểm)

Tác giả tự xếp độ khó: medium/hard. CTFtime: task #8087, sự kiện #779, gắn tag `diffie-hellman`, `crypto`, `wireshark`, có 1 writeup.

> Ever since their hella successful ICO, the crypto experts at VapeCoinIO have put
> developers first with their simple, intuitive, and hella secure API. Once you've
> created your account and set up your wallet, you can access it programatically
> using your VapeID by sending a GET request to
>
>     /api/login?key=<HASH>
>
> where `<HASH>` is your VapeID. Your wallet is transferred to you over TLS, so
> don't worry---it's really, really secure. In fact, it's so secure that Count
> Rugen, the founder and CEO of VapeCoinIO, uses the API for his personal
> Brainwallet.
>
> But here's the thing. Your father made The Count a gleaming, gold-inlayed
> rapier, and when your father came to demand payment, the Count slashed him
> through the heart with the very same sword.
>
> Yours is a story of vengeance.
>
> Your goal is to steal The Count's crypto secrets and use them to bankrupt his
> company. Your new friend, "The Man in Black", is a site-reliability engineer at
> VapeCoinIO. He has obtained a PCAP of a TLS session with a client originating
> from an IP he suspects to be used by The Count's personal laptop. Perhaps he
> accessed his wallet! Can you find a way to recover its contents?

Tạm dịch phần cần thiết: VapeCoinIO cho người dùng lấy ví qua API `GET /api/login?key=<HASH>`, trong đó `<HASH>` là VapeID. Ví được gửi qua TLS nên công ty quảng cáo là "rất an toàn", và chính CEO cũng dùng API này cho ví của mình. Một kỹ sư vận hành bắt được pcap một phiên TLS từ IP nghi là laptop của CEO. Nhiệm vụ: khôi phục nội dung ví.

Handout: `transcript.pcapng` (4,192 byte)
SHA-256: `094afdfeab4b7ec3e658a56e000bdaa60b864b983ca5a68c0cd01c00f59e7162`
Nguồn: https://github.com/ufsit/SwampCTF-2019-Challenges/tree/master/crypto/crypto1 (tải 08/12/2026, HTTP 200)

⚠️ Trong repo nguồn: `README.md` ghi flag ngay đầu và có mục lời giải; `src/solver.go`, `src/README.md` và các file `.pem` là lời giải hoặc khóa. **Không mở khi chưa tự giải xong.** Sau khi giải, `src/api/`, `srv.sh`, `cli.sh` dùng để dựng lại server gốc cho phần tùy biến.
