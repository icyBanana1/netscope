import unittest

from netscope.utils import parse_ports, pick_top_ports


class TestPortParsing(unittest.TestCase):
    def test_parse_ports(self) -> None:
        self.assertEqual(parse_ports("22,80,443,8000-8002"), [22, 80, 443, 8000, 8001, 8002])

    def test_parse_ports_reversed_range(self) -> None:
        self.assertEqual(parse_ports("5-3"), [3, 4, 5])

    def test_pick_top_ports(self) -> None:
        self.assertEqual(len(pick_top_ports(5)), 5)


if __name__ == "__main__":
    unittest.main()
