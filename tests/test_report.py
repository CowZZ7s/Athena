import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import report

META = {"target": "192.168.1.10", "tester": "Lab Operator",
        "scope": "Isolated home lab", "start_date": "2026-01-01", "end_date": "2026-01-02"}

class TestReportGeneration(unittest.TestCase):
    def test_empty_sessions_render(self):
        html = report.generate_html({}, META)
        self.assertIn("192.168.1.10", html)
        self.assertIn("Lab Operator", html)
    def test_meta_is_escaped(self):
        meta = dict(META, tester='<script>alert(1)</script>')
        html = report.generate_html({}, meta)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)
    def test_gather_session_renders(self):
        # Regression: report crashed when a Gather session existed (PR #2).
        sessions = {"gather": {"target": "192.168.1.10", "findings": []}}
        html = report.generate_html(sessions, META)
        self.assertIsInstance(html, str)
        self.assertGreater(len(html), 500)
    def test_severity_badge(self):
        self.assertIn("CRITICAL", report._badge("CRITICAL"))
        self.assertIn("UNKNOWN", report._badge("UNKNOWN"))
    def test_escape_helper(self):
        self.assertEqual(report._e("<b>&"), "&lt;b&gt;&amp;")

if __name__ == "__main__":
    unittest.main()
