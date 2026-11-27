
import unittest
from backend.url_analyzer import analyze_url

class TestURLAnalyzer(unittest.TestCase):

    def test_https_url(self):
        result = analyze_url("https://example.com")
        self.assertTrue(result["valid"])

    def test_http_detection(self):
        result = analyze_url("http://example.com")
        self.assertIn(
            "URL does not use HTTPS",
            result["findings"]
        )

    def test_ip_detection(self):
        result = analyze_url("http://192.168.1.10")
        self.assertTrue(
            any("IP address" in f for f in result["findings"])
        )

    def test_shortener_detection(self):
        result = analyze_url("https://bit.ly/example")
        self.assertTrue(
            any("shortening service" in f for f in result["findings"])
        )

    def test_keyword_detection(self):
        result = analyze_url("https://example.com/verify-account")
        self.assertTrue(
            any("keywords detected" in f for f in result["findings"])
        )

    def test_empty_input(self):
        result = analyze_url("")
        self.assertFalse(result["valid"])

if __name__ == "__main__":
    unittest.main()