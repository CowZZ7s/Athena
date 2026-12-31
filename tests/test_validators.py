import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import validators as v

class TestValidateIp(unittest.TestCase):
    def test_valid_ipv4(self): self.assertEqual(v.validate_ip("192.168.1.10"), (True, "192.168.1.10"))
    def test_valid_hostname(self): self.assertTrue(v.validate_ip("lab-target.local")[0])
    def test_valid_cidr(self): self.assertTrue(v.validate_ip("10.10.10.0/24")[0])
    def test_empty_rejected(self): self.assertFalse(v.validate_ip("  ")[0])
    def test_bad_octet_rejected(self): self.assertFalse(v.validate_ip("999.1.1.1")[0])
    def test_injection_rejected(self): self.assertFalse(v.validate_ip("1.1.1.1; rm -rf /")[0])

class TestValidatePort(unittest.TestCase):
    def test_valid(self): self.assertEqual(v.validate_port("443"), (True, 443))
    def test_bounds(self):
        self.assertTrue(v.validate_port(1)[0]); self.assertTrue(v.validate_port(65535)[0])
    def test_out_of_range(self):
        self.assertFalse(v.validate_port(0)[0]); self.assertFalse(v.validate_port(65536)[0])
    def test_non_numeric(self): self.assertFalse(v.validate_port("https")[0])

class TestValidateCidr(unittest.TestCase):
    def test_valid(self): self.assertTrue(v.validate_cidr("10.0.0.0/8")[0])
    def test_bad_prefix(self): self.assertFalse(v.validate_cidr("10.0.0.0/33")[0])
    def test_bad_octet(self): self.assertFalse(v.validate_cidr("300.0.0.0/24")[0])
    def test_missing_prefix(self): self.assertFalse(v.validate_cidr("10.0.0.0")[0])

class TestSessionAndModule(unittest.TestCase):
    def test_session_id(self):
        self.assertEqual(v.validate_session_id("3"), (True, "3"))
        self.assertFalse(v.validate_session_id("0")[0])
        self.assertFalse(v.validate_session_id("x")[0])
    def test_msf_module_valid(self):
        self.assertTrue(v.validate_msf_module("exploit/windows/smb/ms17_010_eternalblue")[0])
    def test_msf_module_injection_rejected(self):
        self.assertFalse(v.validate_msf_module("exploit/x; id")[0])
        self.assertFalse(v.validate_msf_module("../../etc/passwd")[0])
    def test_encoder(self):
        self.assertEqual(v.validate_encoder(""), (True, ""))
        self.assertTrue(v.validate_encoder("x86/shikata_ga_nai")[0])
        self.assertFalse(v.validate_encoder("a;id")[0])
    def test_iterations_clamped(self):
        self.assertEqual(v.validate_iterations("0"), (True, 1))
        self.assertEqual(v.validate_iterations("99"), (True, 10))
        self.assertFalse(v.validate_iterations("many")[0])

class TestSanitisation(unittest.TestCase):
    def test_path_traversal_stripped(self):
        self.assertEqual(v.sanitise_filename("../../etc/passwd"), "passwd")
        self.assertEqual(v.sanitise_filename("..\\..\\windows\\win.ini"), "win.ini")
    def test_unsafe_chars_replaced(self):
        self.assertNotIn(";", v.sanitise_filename("a;b c.txt"))
    def test_hidden_file_dot_stripped(self):
        self.assertFalse(v.sanitise_filename(".hidden").startswith("."))
    def test_empty_fallback(self): self.assertEqual(v.sanitise_filename("..."), "output")
    def test_html_escape(self):
        self.assertEqual(v.esc('<script>alert("x")</script>'),
                         "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;")
    def test_session_target(self):
        self.assertTrue(v.validate_session_target({"target": "192.168.1.10"})[0])
        self.assertFalse(v.validate_session_target({})[0])
        self.assertFalse(v.validate_session_target({"target": "a;id"})[0])
    def test_session_modules_redacted(self):
        attempts = [{"module": "exploit/windows/smb/ms17_010_eternalblue"},
                    {"module": "bad;module"}]
        safe = v.validate_session_msf_modules(attempts)
        self.assertEqual(safe[0]["module"], "exploit/windows/smb/ms17_010_eternalblue")
        self.assertIn("REDACTED", safe[1]["module"])

if __name__ == "__main__":
    unittest.main()
