import unittest
import argparse

from port_scanner import parse_ports


class ParsePortsTests(unittest.TestCase):
    def test_single_ports_and_ranges(self):
        self.assertEqual(parse_ports("22,80,443,8000-8002"),
                         [22, 80, 443, 8000, 8001, 8002])

    def test_duplicates_are_removed(self):
        self.assertEqual(parse_ports("80,80,79-81"), [79, 80, 81])

    def test_invalid_port_is_rejected(self):
        with self.assertRaises(argparse.ArgumentTypeError):
            parse_ports("0,80")

    def test_reversed_range_is_rejected(self):
        with self.assertRaises(argparse.ArgumentTypeError):
            parse_ports("90-80")

    def test_too_many_ports_are_rejected(self):
        with self.assertRaises(argparse.ArgumentTypeError):
            parse_ports("1-5000")


if __name__ == "__main__":
    unittest.main()
