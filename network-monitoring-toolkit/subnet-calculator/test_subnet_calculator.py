import unittest
from subnet_calculator import calculate


class SubnetCalculatorTests(unittest.TestCase):
    def test_ipv4_slash24(self):
        result = calculate("192.168.10.0/24")
        self.assertEqual(result["network"], "192.168.10.0/24")
        self.assertEqual(result["total_addresses"], 256)
        self.assertEqual(result["usable_hosts"], 254)
        self.assertEqual(result["first_host"], "192.168.10.1")
        self.assertEqual(result["last_host"], "192.168.10.254")
        self.assertEqual(result["broadcast"], "192.168.10.255")

    def test_normalizes_host_bits_by_default(self):
        self.assertEqual(calculate("192.168.10.25/24")["network"], "192.168.10.0/24")

    def test_strict_rejects_host_bits(self):
        with self.assertRaises(ValueError):
            calculate("192.168.10.25/24", strict=True)

    def test_ipv6(self):
        result = calculate("2001:db8::/126")
        self.assertEqual(result["version"], 6)
        self.assertEqual(result["total_addresses"], 4)
        self.assertIsNone(result["broadcast"])
        self.assertEqual(result["first_host"], "2001:db8::1")

    def test_point_to_point_ipv4(self):
        result = calculate("192.0.2.0/31")
        self.assertEqual(result["usable_hosts"], 2)
        self.assertEqual(result["first_host"], "192.0.2.0")
        self.assertEqual(result["last_host"], "192.0.2.1")


if __name__ == "__main__":
    unittest.main()
