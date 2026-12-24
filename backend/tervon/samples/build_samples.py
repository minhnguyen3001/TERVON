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


def _mail(headers: str, content_type: str, body: str) -> str:
    """A one-part synthetic email: fixed headers, CRLF line ends."""
    lines = [*headers.splitlines(), "Date: Mon, 01 Jan 2024 09:00:00 +0000", "MIME-Version: 1.0",
             f"Content-Type: {content_type}; charset=utf-8", "", *body.splitlines()]  # fmt: skip
    return "\r\n".join(lines) + "\r\n"


# Example Bank and Example Pay are the fictional brands in engines/phishing/brands.json.
_LOOKALIKE_EML = _mail(
    "From: Example Bank <alerts@examplebank.test>\n"
    "To: customer@example.test\n"
    "Subject: Your monthly statement is ready\n"
    "Message-ID: <synthetic-sample-0002@examplebank.test>",
    "text/html",
    "<html><body>\n"
    "<p>SYNTHETIC SAMPLE: invented for demonstration. Not a real message.</p>\n"
    "<p>Your statement is ready. Open it at\n"
    '<a href="https://examp1ebank.test/statement">www.examplebank.test</a></p>\n'
    "</body></html>",
)

_MISMATCHED_SENDER_EML = _mail(
    "From: ExamplePay Billing <billing@mailer.example.net>\n"
    "Reply-To: payments@example.org\n"
    "To: customer@example.test\n"
    "Subject: Invoice 0000 from ExamplePay\n"
    "Message-ID: <synthetic-sample-0003@mailer.example.net>",
    "text/plain",
    "SYNTHETIC SAMPLE: invented for demonstration. Not a real message.\n"
    "\n"
    "Please find invoice 0000 attached. Reply to this message to arrange payment.\n"
    "\n"
    "ExamplePay Billing",
)

_LOGIN_FORM_EML = _mail(
    "From: Example Pay <support@examplepay.test>\n"
    "To: customer@example.test\n"
    "Subject: Sign in to keep your account\n"
    "Message-ID: <synthetic-sample-0004@examplepay.test>",
    "text/html",
    "<html><body>\n"
    "<p>SYNTHETIC SAMPLE: invented for demonstration. Not a real message.</p>\n"
    "<p>Sign in below to keep your account.</p>\n"
    '<form action="https://forms.example.test/collect" method="post">\n'
    '<input type="text" name="user"> <input type="password" name="password">\n'
    '<input type="submit" value="Sign in">\n'
    "</form>\n"
    "</body></html>",
)

_CLEAN_EML = _mail(
    "From: Example Pay <news@examplepay.test>\n"
    "To: customer@example.test\n"
    "Subject: Our new help pages\n"
    "Message-ID: <synthetic-sample-0005@examplepay.test>",
    "text/plain",
    "SYNTHETIC SAMPLE: invented for demonstration. Not a real message.\n"
    "\n"
    "Hello,\n"
    "\n"
    "Our help pages have a new look. You can read them at https://www.examplepay.test/help\n"
    "\n"
    "Example Pay",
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

_SYN = "SYNTHETIC SAMPLE: a deliberately vulnerable line for demonstration. Not real code."
# Every vulnerable line and credential below is fake, and written without dotted names
# the indicator inventory would list as domains; each hits one rule in
# engines/codebase/rules.py. No file sits in a test/docs folder, so each keeps full severity.
_REPO_VULNERABLE = {
    "requirements.txt": "# SYNTHETIC SAMPLE repository\nexample-package==0.0.0\n",
    "app.py": (
        '"""SYNTHETIC SAMPLE: a tiny fake app. Not real code."""\n'
        "from config import CLOUD_ACCESS_KEY, DB_PASSWORD\n"
        "\n"
        "\n"
        "def main():\n"
        "    print('connecting with', CLOUD_ACCESS_KEY, DB_PASSWORD)\n"
    ),
    "config.py": (
        "# SYNTHETIC SAMPLE: the credentials below are fake and obviously invalid.\n"
        'CLOUD_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE-NOT-REAL"\n'
        'DB_PASSWORD = "not-a-real-password"\n'
        'API_URL = "http://api.example.test/v1"\n'
    ),
    "jobs.py": f'"""{_SYN}"""\n\n\ndef run(expression):\n    return eval(expression)\n',
    "render.js": f"// {_SYN}\nfunction render(userInput) {{\n  return eval(userInput);\n}}\n",
    "Runner.java": (
        f"// {_SYN}\nclass Runner {{\n  Object load(InputStream in) throws Exception {{\n"
        "    return new ObjectInputStream(in).readObject();\n  }\n}\n"
    ),
    "readline.c": (
        f"/* {_SYN} */\n#include <stdio.h>\n\nvoid read_name(char *buf) {{\n    gets(buf);\n}}\n"
    ),
    "fetch.go": (
        f'// {_SYN}\npackage fetch\n\nimport "crypto/tls"\n\nfunc config() *tls.Config {{\n'
        "\treturn &tls.Config{InsecureSkipVerify: true}\n}\n"
    ),
}

_REPO_CLEAN = {
    "requirements.txt": "# SYNTHETIC SAMPLE repository\nexample-package==0.0.0\n",
    "hello.py": (
        '"""SYNTHETIC SAMPLE: a tiny clean app for demonstration. Not real code."""\n'
        "\n"
        "\n"
        "def greet(name):\n"
        '    return "Hello, " + name\n'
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


def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:  # stored, not deflated: no zlib-version dependence
        for name, text in files.items():
            info = zipfile.ZipInfo(name, date_time=(2024, 1, 1, 0, 0, 0))
            info.external_attr = 0o100644 << 16
            zf.writestr(info, text)
    return buf.getvalue()


def build_all() -> dict[str, bytes]:
    """{file name in data/: bytes}"""
    return {
        "phishing.eml": _EML.encode(),
        "lookalike-link.eml": _LOOKALIKE_EML.encode(),
        "mismatched-sender.eml": _MISMATCHED_SENDER_EML.encode(),
        "login-form.eml": _LOGIN_FORM_EML.encode(),
        "clean.eml": _CLEAN_EML.encode(),
        "urls.txt": _URLS.encode(),
        "repo-vulnerable.zip": _zip(_REPO_VULNERABLE),
        "repo-clean.zip": _zip(_REPO_CLEAN),
        "capture.pcap": _pcap(),
    }


if __name__ == "__main__":
    DATA_DIR.mkdir(exist_ok=True)
    for name, data in build_all().items():
        (DATA_DIR / name).write_bytes(data)
