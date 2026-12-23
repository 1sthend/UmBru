"""Codec for the stub slot block (stub_entry+0x3F8 .. +0x440).

The slot block holds the OEP, the NXIT/NXRS/NXIC table RVAs, the TLS chain
slots and the runtime configuration.  It is stored XORed with a ChaCha20
keystream whose 256-bit key is SHA-256 over the stub code bytes right before
stub_entry, so every stub build gets a different stream and nothing in the
block is readable at rest.  The stub decodes it into a stack copy at entry;
these helpers let the packer tools write and patch individual slots of the
encoded block.

Keep this in sync with slots_decode()/slot_key() in stub/stub.cpp.
"""
import umbra_crypto

MASK32 = 0xFFFFFFFF
SLOT_BLOCK_START = 0x3F8
SLOT_BLOCK_END = 0x440
SLOT_WORDS = (SLOT_BLOCK_END - SLOT_BLOCK_START) // 4
KEY_BYTES = 128
KEY_LABEL = b"UMBRA-SLOT-v2"
NONCE = b"SLOTBLOCK\0\0\1"


def slot_key(buf, entry):
    """256-bit key derived from the KEY_BYTES stub bytes ending at `entry`."""
    return umbra_crypto.sha256(KEY_LABEL + bytes(buf[entry - KEY_BYTES:entry]))


def keystream(key, count):
    raw = umbra_crypto.chacha20_xor(b"\0" * (4 * count), key, NONCE)
    return [int.from_bytes(raw[4 * i:4 * i + 4], "little") for i in range(count)]


def decode(buf, entry):
    """Return the decoded slot words for the block at `entry`."""
    ks = keystream(slot_key(buf, entry), SLOT_WORDS)
    words = []
    for i in range(SLOT_WORDS):
        off = entry + SLOT_BLOCK_START + 4 * i
        words.append(int.from_bytes(buf[off:off + 4], "little") ^ ks[i])
    return words


def encode_words(buf, entry, words):
    if len(words) != SLOT_WORDS:
        raise ValueError("slot block needs %d words" % SLOT_WORDS)
    ks = keystream(slot_key(buf, entry), SLOT_WORDS)
    for i in range(SLOT_WORDS):
        off = entry + SLOT_BLOCK_START + 4 * i
        buf[off:off + 4] = ((words[i] & MASK32) ^ ks[i]).to_bytes(4, "little")


def encode(buf, entry):
    """Obfuscate a buffer that currently holds the plaintext slot words."""
    ks = keystream(slot_key(buf, entry), SLOT_WORDS)
    for i in range(SLOT_WORDS):
        off = entry + SLOT_BLOCK_START + 4 * i
        word = int.from_bytes(buf[off:off + 4], "little")
        buf[off:off + 4] = (word ^ ks[i]).to_bytes(4, "little")


def get_slot(buf, entry, slot):
    return decode(buf, entry)[(slot - SLOT_BLOCK_START) // 4]


def set_slot(buf, entry, slot, value):
    words = decode(buf, entry)
    words[(slot - SLOT_BLOCK_START) // 4] = value & MASK32
    encode_words(buf, entry, words)
