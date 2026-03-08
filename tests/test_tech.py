import unittest

from netscope.core.tech import detect_technologies, extract_title


class TestTechDetection(unittest.TestCase):
    def test_detects_headers_and_body_signals(self) -> None:
        headers = {"server": "nginx", "x-powered-by": "Express"}
        html = "<html><head><title>Demo</title></head><body><script src='/_next/static/main.js'></script></body></html>"
        tech = detect_technologies(headers, html)
        self.assertIn("nginx", tech)
        self.assertIn("Express", tech)
        self.assertIn("React", tech)

    def test_extract_title(self) -> None:
        html = "<title>  NetScope Demo  </title>"
        self.assertEqual(extract_title(html), "NetScope Demo")


if __name__ == "__main__":
    unittest.main()
