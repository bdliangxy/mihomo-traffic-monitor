import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from mihomo_traffic_monitor import MihomoClient, TrafficDatabase, display_width, fit, render_table


def connection(cid="c1", download=0, upload=0, host="example.com", ip="1.2.3.4", process="chrome.exe", chains=None, start="2026-01-01T00:00:00Z"):
    return {
        "id": cid,
        "start": start,
        "download": download,
        "upload": upload,
        "chains": ["香港 01", "自动选择"] if chains is None else chains,
        "metadata": {
            "host": host,
            "destinationIP": ip,
            "destinationPort": "443",
            "sourceIP": "127.0.0.1",
            "sourcePort": "50000",
            "network": "tcp",
            "type": "HTTPS",
            "process": process,
        },
    }


class TrafficDatabaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / "traffic.db")
        self.db = TrafficDatabase(self.path, ["DIRECT", "REJECT", "REJECT-DROP"], 3)

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def test_first_snapshot_and_delta_are_counted_once(self):
        self.db.process_snapshot([connection(download=100, upload=10)], now=1000)
        self.db.process_snapshot([connection(download=160, upload=25)], now=1001)
        row = self.db.top_items("target", "all", 1)[0]
        self.assertEqual(row["download"], 160)
        self.assertEqual(row["upload"], 25)

    def test_direct_and_reject_are_excluded(self):
        self.db.process_snapshot([
            connection(cid="d", download=1000, chains=["DIRECT"]),
            connection(cid="r", download=2000, chains=["REJECT"]),
        ], now=1000)
        self.assertEqual(self.db.total_proxy_bytes("all"), 0)

    def test_restart_uses_persisted_baseline(self):
        self.db.process_snapshot([connection(download=100)], now=1000)
        self.db.close()
        self.db = TrafficDatabase(self.path, ["DIRECT", "REJECT", "REJECT-DROP"], 3)
        self.db.process_snapshot([connection(download=130)], now=1001)
        self.assertEqual(self.db.total_proxy_bytes("all"), 130)
        self.assertEqual(self.db.total_proxy_bytes("session"), 30)

    def test_counter_reset_counts_from_zero(self):
        self.db.process_snapshot([connection(download=500)], now=1000)
        self.db.process_snapshot([connection(download=20)], now=1001)
        self.assertEqual(self.db.total_proxy_bytes("all"), 520)

    def test_reused_id_with_different_start_is_new_connection(self):
        self.db.process_snapshot([connection(download=100, start="one")], now=1000)
        self.db.process_snapshot([connection(download=40, start="two")], now=1001)
        self.assertEqual(self.db.total_proxy_bytes("all"), 140)

    def test_one_missing_snapshot_does_not_duplicate(self):
        self.db.process_snapshot([connection(download=100)], now=1000)
        self.db.process_snapshot([], now=1001)
        self.db.process_snapshot([connection(download=120)], now=1002)
        self.assertEqual(self.db.total_proxy_bytes("all"), 120)

    def test_process_node_and_ip_fallback(self):
        self.db.process_snapshot([
            connection(download=1024, host="", ip="8.8.8.8", process="dns.exe", chains=["日本 02", "PROXY"])
        ], now=1000)
        self.assertEqual(self.db.top_items("target", "all", 1)[0]["key"], "8.8.8.8")
        self.assertEqual(self.db.top_items("process", "all", 1)[0]["key"], "dns.exe")
        self.assertEqual(self.db.top_items("node", "all", 1)[0]["key"], "日本 02")

    def test_cjk_text_is_fitted_to_terminal_width(self):
        result = fit("香港节点ABC", 8)
        self.assertEqual(display_width(result), 8)
        self.assertIn("…", result)

    def test_rates_are_based_on_the_latest_snapshot_interval(self):
        self.db.process_snapshot([connection(download=100, upload=10)], now=1000)
        self.db.process_snapshot([connection(download=160, upload=30)], now=1002)
        row = self.db.top_items("target", "all", 1)[0]
        self.assertEqual(row["download_rate"], 30)
        self.assertEqual(row["upload_rate"], 10)

    def test_table_does_not_exceed_requested_width(self):
        row = {"key": "a-very-long-domain.example", "download": 1, "upload": 1, "total": 2,
               "download_rate": 0, "upload_rate": 0, "node": "a-very-long-node"}
        lines = render_table("标题", [row], True, 100)
        self.assertTrue(all(display_width(line) <= 100 for line in lines))

    def test_clear_data_removes_history_and_connection_baselines(self):
        self.db.process_snapshot([connection(download=100, upload=20)], now=1000)
        self.db.clear_data()
        self.assertEqual(self.db.total_proxy_bytes("all"), 0)
        self.db.process_snapshot([connection(download=150, upload=30)], now=1001)
        row = self.db.top_items("target", "all", 1)[0]
        self.assertEqual(row["download"], 150)
        self.assertEqual(row["upload"], 30)



class MihomoClientTests(unittest.TestCase):
    def test_fetch_connections_with_bearer_secret(self):
        expected = [connection(download=123)]

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path != "/connections" or self.headers.get("Authorization") != "Bearer test-secret":
                    self.send_response(401)
                    self.end_headers()
                    return
                body = json.dumps({"connections": expected}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = MihomoClient(f"127.0.0.1:{server.server_port}", "test-secret", 2)
            result = client.fetch_connections()
            self.assertEqual(result[0]["download"], 123)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
