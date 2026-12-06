import struct
import unittest

from dns_security_analyzer import decode_name, encode_name, parse_response


class DNSAnalyzerTests(unittest.TestCase):
    def test_encode_name(self):
        self.assertEqual(encode_name("example.com"), b"\x07example\x03com\x00")

    def test_decode_compressed_name(self):
        packet = b"\x07example\x03com\x00\xc0\x00"
        self.assertEqual(decode_name(packet, 13), ("example.com", 15))

    def test_parse_minimal_response(self):
        ident = 0x1234
        question = encode_name("example.com") + struct.pack("!HH", 1, 1)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + b"\x5d\xb8\xd8\x22"
        packet = struct.pack("!HHHHHH", ident, 0x8180, 1, 1, 0, 0) + question + answer
        parsed = parse_response(packet, ident)
        self.assertEqual(parsed["rcode"], 0)
        self.assertEqual(parsed["records"][0]["value"], "93.184.216.34")

    def test_rejects_transaction_id_mismatch(self):
        with self.assertRaises(ValueError):
            parse_response(b"\x00" * 12, 1)


if __name__ == "__main__":
    unittest.main()
