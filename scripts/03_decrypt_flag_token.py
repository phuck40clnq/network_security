import os
from cryptography.fernet import Fernet

key = os.environ["AES_FLAG_KEY"].encode()
f = Fernet(key)
token = b"gAAAAABpNXDCHUJ4YqH0Md2p6tzE303L8z5kPpPPWwYYrXUdiyW89eCaWWL1dbYU2JYj7SUvdwySW_egZDRF0fyFGxPua2KoFmd8upKP7cZv55jVp_SzItA="
token += b"=" * ((4 - len(token) % 4) % 4)
flag = f.decrypt(token).decode("utf-8")
print(repr(flag), len(flag))
