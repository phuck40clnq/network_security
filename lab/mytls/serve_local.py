#!/usr/bin/env python3
"""Chạy server myTLS trên máy, không cần Docker.

Mỗi kết nối TCP vào 127.0.0.1:1337 được phục vụ bởi một tiến trình server.py riêng,
chạy trong một thư mục tạm mới (giống bản gốc: mỗi người chơi một môi trường sạch).
server.py đọc/ghi qua stdin/stdout, nên ta nối socket vào stdin/stdout của nó.

Chạy:  ../../.venv/bin/python -I serve_local.py      (hoặc ./run.sh)
Dừng:  Ctrl+C
"""
import os
import shutil
import socketserver
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SECRET = os.path.join(HERE, 'secret_KHONG_MO')      # khóa riêng server + flag giả
PUBLIC = ['ca-crt.pem', 'server-ecdhcert.pem']        # file công khai
PRIVATE = ['server-ecdhkey.pem', 'flag.txt']          # file người giải không được xem
HOST, PORT = '127.0.0.1', 1337                         # chỉ nghe trên máy này


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        work = tempfile.mkdtemp(prefix='mytls_')
        try:
            # Môi trường sạch cho kết nối này: chép chứng thư, khóa server, flag.
            for name in PUBLIC:
                shutil.copy(os.path.join(HERE, name), work)
            for name in PRIVATE:
                shutil.copy(os.path.join(SECRET, name), work)
            # /tmp/storage/0..9 mà server.py dùng: tạo riêng trong thư mục tạm.
            storage = os.path.join(work, 'storage')
            os.mkdir(storage)
            for i in range(10):
                open(os.path.join(storage, str(i)), 'wb').close()
            env = dict(os.environ, MYTLS_FLAG='flag.txt',
                       MYTLS_STORAGE=storage, PYTHONUNBUFFERED='1')
            sock = self.request
            proc = subprocess.Popen(
                [sys.executable, '-I', os.path.join(HERE, 'server.py')],
                cwd=work, env=env, stdin=sock.fileno(), stdout=sock.fileno(),
                stderr=subprocess.DEVNULL)
            try:
                proc.wait(timeout=600)                 # giới hạn 10 phút như bản gốc
            except subprocess.TimeoutExpired:
                proc.kill()
        finally:
            shutil.rmtree(work, ignore_errors=True)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == '__main__':
    with Server((HOST, PORT), Handler) as srv:
        print(f'myTLS server: nc {HOST} {PORT}   (Ctrl+C để dừng)', flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
