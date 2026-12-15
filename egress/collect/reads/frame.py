"""Delimiter framing for the batch reads.

One opener line, one base64 line, one closer line. Because the payload travels
base64-encoded, a payload containing the delimiters cannot break the framing.
"""
import base64
import binascii

OPEN = "@@EGRESS:{}@@"
CLOSE = "@@END:{}@@"


def frame(name, payload):
    blob = base64.b64encode(payload.encode("utf-8", "surrogateescape")).decode("ascii")
    return f"{OPEN.format(name)}\n{blob}\n{CLOSE.format(name)}\n"


def decode(text):
    """Yield (name, payload) for every balanced frame; junk is ignored."""
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index].strip()
        if line.startswith("@@EGRESS:") and line.endswith("@@"):
            name = line[len("@@EGRESS:"):-2]
            blob = []
            index += 1
            while index < len(lines) and lines[index].strip() != CLOSE.format(name):
                blob.append(lines[index].strip())
                index += 1
            if index < len(lines):
                try:
                    raw = base64.b64decode("".join(blob), validate=True)
                except (ValueError, binascii.Error):
                    raw = b""
                yield name, raw.decode("utf-8", "surrogateescape")
            index += 1
            continue
        index += 1
