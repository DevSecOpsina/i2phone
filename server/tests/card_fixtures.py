import base64

from server import cardgen


# A public test Destination with a four-byte key certificate.
DEST = base64.b64encode(bytes(range(128)) * 3 + bytes.fromhex("05000400070004")).decode()
B32 = "vh4fnsjww63wl347yrj34gmohbatpv3aeldm5gau355xhjwpv4nq.b32.i2p"


def credential(ext):
    return cardgen.generate(ext, DEST, "wss://example.test/stream", "A" * 43,
                            "https://example.test/snapshot.tar.gz", "0" * 64)
