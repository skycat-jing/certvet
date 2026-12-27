import unittest

from certvet.der import (
    DerError,
    decode_bit_string,
    decode_boolean,
    decode_integer,
    decode_oid,
    parse_children,
    read_tlv,
)


class DerTests(unittest.TestCase):
    def test_read_tlv_short_length(self):
        tag, value, end = read_tlv(b"\x02\x03abc")
        self.assertEqual(tag, 0x02)
        self.assertEqual(value, b"abc")
        self.assertEqual(end, 5)

    def test_read_tlv_long_length(self):
        data = b"\x04\x82\x01\x00" + b"x" * 256
        tag, value, end = read_tlv(data)
        self.assertEqual(tag, 0x04)
        self.assertEqual(len(value), 256)
        self.assertEqual(end, len(data))

    def test_read_tlv_truncated(self):
        with self.assertRaises(DerError):
            read_tlv(b"\x02\x05ab")
        with self.assertRaises(DerError):
            read_tlv(b"\x30")
        with self.assertRaises(DerError):
            read_tlv(b"")

    def test_indefinite_length_rejected(self):
        with self.assertRaises(DerError):
            read_tlv(b"\x30\x80\x00\x00")

    def test_parse_children(self):
        data = b"\x30\x06\x02\x01\x05\x02\x01\x06"
        tag, value, _ = read_tlv(data)
        self.assertEqual(tag, 0x30)
        children = parse_children(value)
        self.assertEqual([t for t, _ in children], [0x02, 0x02])
        self.assertEqual(children[0][1], b"\x05")

    def test_decode_oid(self):
        self.assertEqual(decode_oid(bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B])), "1.2.840.113549.1.1.11")
        self.assertEqual(decode_oid(b"\x55\x1d\x13"), "2.5.29.19")
        self.assertEqual(decode_oid(b"\x2b\x65\x70"), "1.3.101.112")

    def test_decode_oid_truncated(self):
        with self.assertRaises(DerError):
            decode_oid(b"\x2a\x86")
        with self.assertRaises(DerError):
            decode_oid(b"")

    def test_decode_integer(self):
        self.assertEqual(decode_integer(b"\x01\x00"), 256)
        self.assertEqual(decode_integer(b"\x00\xff"), 255)

    def test_decode_boolean(self):
        self.assertTrue(decode_boolean(b"\xff"))
        self.assertFalse(decode_boolean(b"\x00"))
        with self.assertRaises(DerError):
            decode_boolean(b"")

    def test_decode_bit_string(self):
        unused, payload = decode_bit_string(b"\x05\xa0")
        self.assertEqual(unused, 5)
        self.assertEqual(payload, b"\xa0")
        with self.assertRaises(DerError):
            decode_bit_string(b"\x09\xa0")
        with self.assertRaises(DerError):
            decode_bit_string(b"")


if __name__ == "__main__":
    unittest.main()
