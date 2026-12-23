"""Codec for the stub slot block (stub_entry+0x3F8 .. +0x460).

The slot block holds the OEP, the NXIT/NXRS/NXIC table RVAs, the TLS chain
slots, the runtime configuration, the guard slots and a 256-bit MAC.  It is
stored XORed with a ChaCha20 keystream whose 256-bit key is SHA-256 over the
stub code bytes right before stub_entry, so every stub build gets a different
stream and nothing in the block is readable at rest.  The last eight words are
HMAC-SHA256 over the eighteen data words (keyed from the same slot key), so a
patched word (OEP, NXIC RVA, guard RVA, config, ...) makes the block fail to
decode.  The stub decodes it into a stack copy at entry and terminates on a MAC
mismatch; these helpers let the packer tools write and patch individual slots
of the encoded block.

The original entry point is not stored as an RVA.  Slot 0x3F8 holds
``(oep_rva - stub_entry_rva) ^ mask``, where the mask is an HMAC of the slot
key, and slot 0x43C holds a 32-bit HMAC tag over the encoded word.  The stub
rebuilds the OEP from its own relocated address at run time and refuses to
run when the tag does not verify (see slot_entry_rva() in stub/stub.cpp).

Keep this in sync with slots_decode()/slot_key()/slot_entry_rva() in
stub/stub.cpp.
"""
import struct

import umbra_crypto

MASK32 = 0xFFFFFFFF
SLOT_BLOCK_START = 0x3F8
SLOT_DATA_END = 0x440
SLOT_BLOCK_END = 0x460
SLOT_DATA_WORDS = (SLOT_DATA_END - SLOT_BLOCK_START) // 4
SLOT_TAG_WORDS = (SLOT_BLOCK_END - SLOT_DATA_END) // 4
SLOT_WORDS = SLOT_DATA_WORDS + SLOT_TAG_WORDS
KEY_BYTES = 128
KEY_LABEL = b"UMBRA-SLOT-v2"
MAC_LABEL = b"UMBRA-SLOT-MAC-v1"
NONCE = b"SLOTBLOCK\0\0\1"

ENTRY_SLOT = 0x3F8
ENTRY_MAC_SLOT = 0x43C
OEP_MASK_LABEL = b"UMBRA-OEP-MASK"
OEP_MAC_LABEL = b"OEP1"


def slot_key(buf, entry):
    """256-bit key derived from the KEY_BYTES stub bytes ending at `entry`."""
    return umbra_crypto.sha256(KEY_LABEL + bytes(buf[entry - KEY_BYTES:entry]))


def mac_tag(slot_key_bytes, words):
    """HMAC-SHA256 over the data words, in the stub's canonical byte order."""
    key = umbra_crypto.hmac_sha256(slot_key_bytes, MAC_LABEL)
    msg = b"".join(struct.pack("<I", word & MASK32)
                   for word in words[:SLOT_DATA_WORDS])
    return umbra_crypto.hmac_sha256(key, msg)


def keystream(key, count):
    raw = umbra_crypto.chacha20_xor(b"\0" * (4 * count), key, NONCE)
    return [int.from_bytes(raw[4 * i:4 * i + 4], "little") for i in range(count)]


def decode_raw(buf, entry):
    """All SLOT_WORDS after the keystream, MAC not checked."""
    key = slot_key(buf, entry)
    ks = keystream(key, SLOT_WORDS)
    words = []
    for i in range(SLOT_WORDS):
        off = entry + SLOT_BLOCK_START + 4 * i
        words.append(int.from_bytes(buf[off:off + 4], "little") ^ ks[i])
    return words


def decode(buf, entry):
    """Return the decoded data words, or raise ValueError on a MAC mismatch."""
    words = decode_raw(buf, entry)
    stored = b"".join(struct.pack("<I", word)
                      for word in words[SLOT_DATA_WORDS:])
    if stored != mac_tag(slot_key(buf, entry), words):
        raise ValueError("slot block MAC mismatch")
    return words[:SLOT_DATA_WORDS]


def encode_words(buf, entry, words):
    if len(words) != SLOT_DATA_WORDS:
        raise ValueError("slot block needs %d data words" % SLOT_DATA_WORDS)
    key = slot_key(buf, entry)
    plain = [word & MASK32 for word in words]
    plain += list(struct.unpack("<%dI" % SLOT_TAG_WORDS, mac_tag(key, plain)))
    ks = keystream(key, SLOT_WORDS)
    for i in range(SLOT_WORDS):
        off = entry + SLOT_BLOCK_START + 4 * i
        buf[off:off + 4] = (plain[i] ^ ks[i]).to_bytes(4, "little")


def encode(buf, entry):
    """Obfuscate a buffer whose data words are plaintext and MAC the block."""
    words = []
    for i in range(SLOT_DATA_WORDS):
        off = entry + SLOT_BLOCK_START + 4 * i
        words.append(int.from_bytes(buf[off:off + 4], "little"))
    encode_words(buf, entry, words)


def get_slot(buf, entry, slot):
    return decode(buf, entry)[(slot - SLOT_BLOCK_START) // 4]


def set_slot(buf, entry, slot, value):
    words = decode(buf, entry)
    words[(slot - SLOT_BLOCK_START) // 4] = value & MASK32
    encode_words(buf, entry, words)


def oep_mask(key):
    return int.from_bytes(umbra_crypto.hmac_sha256(key, OEP_MASK_LABEL)[:4],
                          "little")


def oep_mac(key, encoded):
    message = OEP_MAC_LABEL + struct.pack("<I", encoded & MASK32)
    return int.from_bytes(umbra_crypto.hmac_sha256(key, message)[:4], "little")


def entry_words(key, stub_rva, oep_rva):
    """Encoded OEP word and its tag for a stub placed at ``stub_rva``."""
    delta = (oep_rva - stub_rva) & MASK32
    encoded = delta ^ oep_mask(key)
    return encoded, oep_mac(key, encoded)


def get_entry(buf, entry, stub_rva):
    """OEP RVA from the slot block, or None for a legacy zero slot."""
    words = decode(buf, entry)
    encoded = words[(ENTRY_SLOT - SLOT_BLOCK_START) // 4]
    tag = words[(ENTRY_MAC_SLOT - SLOT_BLOCK_START) // 4]
    if not encoded and not tag:
        return None
    key = slot_key(buf, entry)
    if oep_mac(key, encoded) != tag:
        raise ValueError("OEP slot tag mismatch")
    delta = encoded ^ oep_mask(key)
    if delta & 0x80000000:
        delta -= 0x100000000
    return (stub_rva + delta) & MASK32


def set_entry(buf, entry, stub_rva, oep_rva):
    """Write the encoded OEP word and its tag into the slot block."""
    key = slot_key(buf, entry)
    encoded, tag = entry_words(key, stub_rva, oep_rva)
    words = decode(buf, entry)
    words[(ENTRY_SLOT - SLOT_BLOCK_START) // 4] = encoded
    words[(ENTRY_MAC_SLOT - SLOT_BLOCK_START) // 4] = tag
    encode_words(buf, entry, words)
