import unittest

from link_checker import check_link


class TestLinkChecker(unittest.TestCase):
    def test_official_site_low_risk(self):
        r = check_link("https://www.facebook.com/login")
        self.assertLess(r.score, 30)

    def test_brand_mismatch_high_risk(self):
        r = check_link("https://facebook-verify-login.example.com/secure")
        self.assertGreaterEqual(r.score, 60)

    def test_shortener_flagged(self):
        r = check_link("https://ln.run/abc123")
        self.assertTrue(any("shortener" in f.en for f in r.findings))

    def test_raw_ip_flagged(self):
        r = check_link("http://192.168.10.5/login")
        self.assertTrue(any("IP" in f.en for f in r.findings))

    def test_punycode_flagged(self):
        r = check_link("https://xn--fcebook-9ua.com/")
        self.assertTrue(any("Punycode" in f.en for f in r.findings))

    def test_at_sign_decoy_flagged(self):
        r = check_link("https://facebook.com@evil.example.net/")
        self.assertTrue(any("@" in f.en for f in r.findings))

    def test_empty_input(self):
        self.assertEqual(check_link("").score, 0)

    def test_bengali_verdict_present(self):
        r = check_link("https://bkash-bonus-free.example.xyz/claim")
        self.assertTrue(r.verdict_bn)
        self.assertGreaterEqual(r.score, 60)

    def test_direct_apk_download_flagged(self):
        r = check_link("https://bkash-bonus.example.xyz/app.apk")
        self.assertTrue(any("downloads an app" in f.en for f in r.findings))
        self.assertGreaterEqual(r.score, 60)

    def test_open_redirect_flagged(self):
        r = check_link("https://www.google.com/url?url=https://evil.example.net/login")
        self.assertTrue(any("Redirect parameter" in f.en for f in r.findings))

    def test_same_site_redirect_not_flagged(self):
        r = check_link("https://www.facebook.com/login?next=/home")
        self.assertFalse(any("Redirect parameter" in f.en for f in r.findings))


if __name__ == "__main__":
    unittest.main()
