#!/bin/bash
# Chạy lại 5 bước chính, dừng ở mỗi bước để người dùng tự chụp màn hình (AI viết, người dùng tự chạy).
# Dùng: bash scripts/chup_anh.sh
cd "$(dirname "$0")/.." || exit 1
export PATH=/usr/local/bin:$PATH
mkdir -p evidence/anh
P=anchor/03_quick_mistake/Chal.pcap

buoc() {  # $1 = số thứ tự và tên ảnh, $2 = lệnh
    clear
    echo "\$ $2"
    echo
    eval "$2"
    echo
    read -r -p "[Ảnh $1] Bấm Cmd+Shift+4, kéo chuột khoanh màn hình này. Xong thì bấm Enter..."
}

echo "Sẽ có 5 bước. Ở mỗi bước: Cmd+Shift+4, kéo chuột khoanh kết quả, rồi bấm Enter."
read -r -p "Bấm Enter để bắt đầu..."
buoc 01_cid_hai_ip "tshark -r $P -Y 'quic.long.packet_type == 0' -T fields -e frame.number -e ip.src -e quic.scid -e quic.dcid"
buoc 02_http3_giai_ma "tshark -r $P -o tls.keylog_file:evidence/03_sslkeylog_recovered.txt -Y http3.headers.method -T fields -e frame.number -e ip.src -e http3.headers.method -e http3.headers.path"
buoc 03_flag ".venv/bin/python -I scripts/03_solve.py --expect evidence/03_flag.txt"
buoc 04_ba_luat "python3 -I detection/detect.py $P"
buoc 05_cham_diem "python3 -I detection/score.py --mo"
clear
echo "Xong. 5 ảnh nằm trên Desktop, nhắn Claude để chuyển vào evidence/anh/."
