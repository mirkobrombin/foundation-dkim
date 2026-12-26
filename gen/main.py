"""Prints signed messages for the tests, made with dkimpy and PyNaCl.

Every line has what should come out, the record of the key and the message in
base64. The keys are made anew each time and forgotten.
"""

import base64
import subprocess

import dkim
import nacl.signing

BODIES = [
    b"",
    b"\r\n",
    b"Hi.\r\n",
    b"no end of line",
    b"  two  words\t here \r\n\r\n   \r\nand  more \t\r\n\r\n\r\n",
    b" \t \r\n",
    b"\r\n\r\nafter empty lines\r\n \r\n",
    "Perch\u00e9 no? \u20ac 5\r\n".encode(),
    b"a\rb\r\nc" + b"x" * 990 + b"\r\n",
]
TOP = (
    b"Received: by mx.example.net; Fri, 1 May 2026 10:00:00 +0000\r\n"
    b"From: Ann  <ann@example.org>\r\n"
    b"To: Bob <bob@example.net>,\r\n\tCarla   <carla@example.net> \r\n"
    b"SUBJECT:   Folded\r\n   words \t of  a subject\r\n"
    b"X-Two: first\r\nX-Two: second\r\n"
    b"Empty:\r\n"
    b"Date: Fri, 1 May 2026 09:59:58 +0000\r\n"
)
FORMS = [b"simple", b"relaxed"]
NAMES = [b"from", b"to", b"subject", b"x-two", b"x-two", b"empty", b"date", b"cc"]


def run(*command, data=None):
    return subprocess.run(command, input=data, capture_output=True, check=True).stdout


def line(result, record, message):
    print(result, record.replace(" ", "~"), base64.b64encode(message).decode())


def sign(message, key, kind, forms=(b"relaxed", b"relaxed"), **more):
    more.setdefault("include_headers", NAMES)
    return dkim.sign(
        message, b"key", b"example.org", key, canonicalize=forms,
        signature_algorithm=kind + b"-sha256", **more,
    ) + message


def main():
    rsa = run("openssl", "genrsa", "-traditional", "2048")
    public = run("openssl", "rsa", "-pubout", "-outform", "DER", data=rsa)
    older = run("openssl", "rsa", "-RSAPublicKey_out", "-outform", "DER", data=rsa)
    seed = nacl.signing.SigningKey.generate()
    ed = base64.b64encode(bytes(seed))
    rsa_record = "v=DKIM1; k=rsa; p=" + base64.b64encode(public).decode()
    ed_record = "v=DKIM1; k=ed25519; p=" + base64.b64encode(bytes(seed.verify_key)).decode()
    keys = [(b"rsa", rsa, rsa_record), (b"ed25519", ed, ed_record)]

    for body in BODIES:
        message = TOP + b"\r\n" + body
        for kind, key, record in keys:
            for top in FORMS:
                for bottom in FORMS:
                    made = sign(message, key, kind, (top, bottom))
                    assert dkim.verify(made, dnsfunc=lambda *a, **k: record.encode())
                    line("fine", record, made)

    message = TOP + b"\r\nHello  there\r\n"
    good = sign(message, ed, b"ed25519")
    strict = sign(message, ed, b"ed25519", (b"simple", b"simple"))
    line("fine", "p=" + base64.b64encode(older).decode(), sign(message, rsa, b"rsa"))
    line("fine", ed_record + "; t=y; h=sha1:sha256; s=email; n=a note;", good)
    line("fine", ed_record, good.replace(b"\r\n", b"\n"))
    line("fine", ed_record, good.replace(b"Hello  there", b"Hello \t there  "))
    line("fine", ed_record, good.replace(b"Received: by", b"Received: from"))
    line("fine", ed_record, good.replace(b"SUBJECT:   Folded", b"Subject: Folded"))
    line("body", ed_record, strict.replace(b"Hello  there", b"Hello there"))
    line("body", ed_record, good.replace(b"Hello", b"Hallo"))
    line("headers", ed_record, strict.replace(b"SUBJECT:", b"Subject:"))
    line("headers", ed_record, good.replace(b"Folded", b"Moulded"))
    line("headers", ed_record, good.replace(b"Empty:", b"Cc: eve@example.com\r\nEmpty:"))
    line("headers", ed_record, good.replace(b"X-Two: first\r\nX-Two: second", b"X-Two: second\r\nX-Two: first"))
    line("partial", ed_record, sign(message, ed, b"ed25519", length=True) + b"More\r\n")
    line("fine", ed_record, sign(message, ed, b"ed25519", length=True))
    line("revoked", "v=DKIM1; k=ed25519; p=", good)
    line("record", "v=DKIM2; k=ed25519; p=AAAA", good)
    line("record", "v=DKIM1; k=ed25519", good)
    line("record", "v=DKIM1; k=ed25519; p=AAAA", good)
    line("record", "nothing here", good)
    line("forbidden", rsa_record, good)
    line("forbidden", ed_record + "; h=sha1", good)
    line("forbidden", ed_record + "; s=other", good)
    inside = sign(message, ed, b"ed25519", identity=b"ann@news.example.org")
    line("fine", ed_record, inside)
    line("forbidden", ed_record + "; t=y:s", inside)
    line("damaged", ed_record, sign(message, ed, b"ed25519", identity=b"ann@example.org").replace(b"i=ann@example.org", b"i=ann@badexample.org"))
    line("damaged", ed_record, good.replace(b"v=1;", b"v=2;"))
    line("damaged", ed_record, good.replace(b"v=1;", b"v=1; v=1;"))
    line("unsupported", rsa_record, good.replace(b"a=ed25519-sha256", b"a=rsa-sha1"))
    line("unsupported", ed_record, good.replace(b"c=relaxed/relaxed", b"c=loose/relaxed"))


main()
