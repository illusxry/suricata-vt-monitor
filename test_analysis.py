import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pandas as pd

from main import EVENT_COLUMNS, SAMPLE_VT, correlate_findings, load_eve, max_dns_window, parse_args, run


def events_frame(rows):
    events = pd.DataFrame(rows, columns=EVENT_COLUMNS)
    events["timestamp"] = pd.to_datetime(events["timestamp"], utc=True)
    return events.sort_values("timestamp")


def reputation(malicious):
    return {"malicious": malicious, "suspicious": 0, "harmless": 1, "undetected": 1}


class AnalysisTests(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(dns_threshold=3, window_seconds=60, vt_threshold=3)

    def test_explicit_vt_snapshot_still_works_when_eve_is_missing(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            argv = ["main.py", "--eve", str(path / "missing.json"),
                    "--vt-json", str(SAMPLE_VT), "--out", str(path)]
            with patch("sys.argv", argv), redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                run(parse_args())
            report = json.loads((path / "report.json").read_text(encoding="utf-8"))

        self.assertEqual(report["sources"]["suricata"]["status"], "unavailable")
        self.assertEqual(report["sources"]["virustotal"]["reports_loaded"], 6)
        self.assertTrue(report["findings"])

    def test_eve_parser_orders_events_and_skips_malformed_lines(self):
        later = {
            "timestamp": "2026-12-01T10:00:02+00:00",
            "event_type": "alert",
            "src_ip": "2001:0db8:0:0:0:0:0:1",
            "alert": {"severity": 2, "signature": "Тестовая сигнатура"},
        }
        earlier = {
            "timestamp": "2026-12-01T13:00:00+03:00",
            "event_type": "dns",
            "src_ip": "192.0.2.1",
            "dns": {"type": "query"},
        }
        bad_time = {"timestamp": "bad date", "event_type": "flow"}
        warnings = []
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "eve.json"
            lines = [json.dumps(later), "{broken", json.dumps(earlier), json.dumps(bad_time)]
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            events, skipped = load_eve(path, warnings)

        self.assertEqual(skipped, 2)
        self.assertTrue(warnings)
        self.assertEqual(events["kind"].tolist(), ["dns", "alert"])
        self.assertEqual(events.loc[0, "timestamp"], pd.Timestamp("2026-12-01T10:00:00Z"))
        self.assertEqual(events.loc[1, "src"], "2001:db8::1")
        self.assertEqual(events.loc[1, "severity"], 2)

    def test_dns_window_has_an_exclusive_right_boundary(self):
        starts = pd.Timestamp("2026-12-01T10:00:00Z")
        stamps = [starts + pd.Timedelta(seconds=seconds) for seconds in (0, 59, 60)]

        count, first, last = max_dns_window(stamps, 60)

        self.assertEqual(count, 2)
        self.assertEqual((first, last), (stamps[0], stamps[1]))

    def test_dns_answers_do_not_trigger_a_burst(self):
        src, dst = "192.0.2.1", "192.0.2.2"
        events = events_frame([
            ("2026-12-01T10:00:00Z", "dns", src, dst, "query", None, None),
            ("2026-12-01T10:00:01Z", "dns", src, dst, "query", None, None),
            ("2026-12-01T10:00:02Z", "dns", src, dst, "answer", None, None),
        ])

        findings, dns_count, urgent_count = correlate_findings(events, {}, self.args)

        self.assertEqual((dns_count, urgent_count), (2, 0))
        self.assertEqual(findings, [])

    def test_dns_burst_at_threshold_is_logged(self):
        src, dst = "192.0.2.1", "192.0.2.2"
        events = events_frame([
            ("2026-12-01T10:00:00Z", "dns", src, dst, "query", None, None),
            ("2026-12-01T10:00:01Z", "dns", src, dst, "query", None, None),
            ("2026-12-01T10:00:02Z", "dns", src, dst, "query", None, None),
        ])

        findings, dns_count, urgent_count = correlate_findings(events, {}, self.args)

        self.assertEqual((len(findings), dns_count, urgent_count), (1, 3, 0))
        self.assertEqual(findings[0]["ip"], src)
        self.assertEqual(findings[0]["score"], 25)
        self.assertEqual(findings[0]["action"], "log")

    def test_same_rule_counts_once_in_cross_source_risk(self):
        src, dst = "192.0.2.1", "198.51.100.2"
        events = events_frame([
            ("2026-12-01T10:00:00Z", "alert", src, dst, None, 1, "Событие А"),
            ("2026-12-01T10:00:01Z", "alert", src, dst, None, 1, "Событие Б"),
        ])

        findings, dns_count, urgent_count = correlate_findings(events, {dst: reputation(3)}, self.args)

        self.assertEqual((len(findings), dns_count, urgent_count), (1, 0, 2))
        result = findings[0]
        self.assertEqual(result["ip"], dst)
        self.assertEqual(result["score"], 95)
        self.assertEqual(result["sources"], ["Suricata", "VirusTotal"])
        self.assertTrue(result["correlated"])
        self.assertEqual(result["action"], "simulate_block_and_notify")

    def test_only_observed_addresses_affect_risk_and_actions(self):
        high, medium, unobserved = "198.51.100.2", "198.51.100.4", "203.0.113.99"
        events = events_frame([
            ("2026-12-01T10:00:00Z", "alert", "192.0.2.1", high, None, 2, "Событие А"),
            ("2026-12-01T10:00:01Z", "alert", medium, "192.0.2.2", None, 2, "Событие Б"),
        ])
        vt = {high: reputation(3), medium: reputation(2), unobserved: reputation(9)}

        findings, _, _ = correlate_findings(events, vt, self.args)

        actual = [(row["ip"], row["score"], row["action"]) for row in findings]
        self.assertEqual(actual, [(high, 80, "notify"), (medium, 35, "review")])
        self.assertEqual(findings[1]["sources"], ["Suricata"])


if __name__ == "__main__":
    unittest.main()
