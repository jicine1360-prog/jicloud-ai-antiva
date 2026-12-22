#!/usr/bin/env python3
"""Generate the two demo artifacts used in the README.

- demo/good.safetensors: a minimal, well-formed safetensors header.
- demo/suspicious.pt: a pickle-framed artifact (protocol 4, os.system
  GLOBAL opcode). It is inert data for the scanner — Antiva never
  deserializes it — and exists only to show a `review` verdict.
"""
import json
import struct
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "demo"


def main() -> None:
    OUT.mkdir(exist_ok=True)
    header = json.dumps(
        {
            "__metadata__": {"format": "pt"},
            "weight": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]},
        }
    ).encode()
    (OUT / "good.safetensors").write_bytes(
        struct.pack("<Q", len(header)) + header + b"\x00" * 16
    )
    (OUT / "suspicious.pt").write_bytes(
        b"\x80\x04\x95\x10\x00\x00\x00\x00\x00\x00\x00\x8c\x0bos\x8c\x0bsystem\x94."
    )
    print(f"wrote {OUT / 'good.safetensors'} and {OUT / 'suspicious.pt'}")


if __name__ == "__main__":
    main()
