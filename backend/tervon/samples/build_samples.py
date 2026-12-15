"""Builds the sample files byte-for-byte reproducibly (stdlib only, fixed timestamps).

Run `python -m tervon.samples.build_samples` to rewrite data/. Every host is example.* / .test /
.invalid and every address is in an RFC 5737 documentation range: nothing here is real.
"""

import io
import socket
import struct
import zipfile
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"

_EML = (
    "From: Example Bank Security <security@mail.example-bank.test>\r\n"
    "To: customer@example.test\r\n"
    "Subject: URGENT: your account will be suspended in 24 hours\r\n"
    "Date: Mon, 01 Jan 2024 09:00:00 +0000\r\n"
    "Message-ID: <synthetic-sample-0001@mail.example-bank.test>\r\n"
    "MIME-Version: 1.0\r\n"
    "Content-Type: text/plain; charset=utf-8\r\n"
    "\r\n"
    "SYNTHETIC SAMPLE: invented for demonstration. Not a real message.\r\n"
    "\r\n"
    "Dear customer,\r\n"
    "\r\n"
    "We detected unusual activity on your Example Bank account. You must verify your\r\n"
    "identity immediately or your account will be suspended.\r\n"
    "\r\n"
    "Verify now: http://secure-login.example.test/verify?session=0000\r\n"
    "\r\n"
    "Questions? Reply to support@example.invalid.\r\n"
    "\r\n"
    "Example Bank Security Team\r\n"
)

_URLS = (
    "# SYNTHETIC SAMPLE: invented URLs on reserved example hosts. Not real sites.\n"
    "http://login.example.test/account/verify\n"
    "https://download.example.invalid/update.exe\n"
    "http://www.example.com/index.html\n"
    "http://198.51.100.23/admin/login.php\n"
    "http://203.0.113.5:8080/payload.bin\n"
    "https://promo-prize.example.test/claim?id=0000\n"
)

_REPO = {
    "requirements.txt": "# SYNTHETIC SAMPLE repository\nexample-package==0.0.0\n",
    "app.py": (
        '"""SYNTHETIC SAMPLE: a tiny fake app. Not real code."""\n'
        "from config import AWS_SECRET_KEY, DB_PASSWORD\n"
        "\n"
        "\n"
        "def main():\n"
        "    print('connecting with', AWS_SECRET_KEY, DB_PASSWORD)\n"
    ),
    "config.py": (
        "# SYNTHETIC SAMPLE: the credentials below are fake and obviously invalid.\n"
        'AWS_SECRET_KEY = "AKIAIOSFODNN7EXAMPLE-NOT-REAL"\n'
        'DB_PASSWORD = "not-a-real-password"\n'
        'API_URL = "http://api.example.test/v1"\n'
    ),
}

_TS = (1_704_067_200, 0)  # 2024-01-01T00:00:00Z
_ETH_IPV4 = bytes.fromhex("00005e00530100005e0053020800")
_HTTP = (
    b"GET /index.html HTTP/1.1\r\nHost: www.example.test\r\nUser-Agent: synthetic-sample\r\n\r\n"
)


def _checksum(data: bytes) -> int:
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return int(~total & 0xFFFF)


def _packet(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, 0x18, 8192, 0, 0) + payload
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, socket.inet_aton(src),
        socket.inet_aton(dst),
    )  # fmt: skip
    ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
    frame = _ETH_IPV4 + ip + tcp
    return struct.pack("<IIII", _TS[0], _TS[1], len(frame), len(frame)) + frame


def _pcap() -> bytes:
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)  # Ethernet
    return (
        header
        + _packet("192.0.2.10", "198.51.100.20", 49152, 80, _HTTP)
        + _packet("203.0.113.7", "192.0.2.10", 80, 49152, b"")
    )


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:  # stored, not deflated: no zlib-version dependence
        for name, text in _REPO.items():
            info = zipfile.ZipInfo(name, date_time=(2024, 1, 1, 0, 0, 0))
            info.external_attr = 0o100644 << 16
            zf.writestr(info, text)
    return buf.getvalue()


def build_all() -> dict[str, bytes]:
    """{file name in data/: bytes}"""
    return {
        "phishing.eml": _EML.encode(),
        "urls.txt": _URLS.encode(),
        "repo.zip": _zip(),
        "capture.pcap": _pcap(),
    }


if __name__ == "__main__":
    DATA_DIR.mkdir(exist_ok=True)
    for name, data in build_all().items():
        (DATA_DIR / name).write_bytes(data)
