import json
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from threading import Thread
from wsgiref.simple_server import make_server

from app import application
from actiongate.audit import GENESIS
from actiongate.trace import verify_trace


class LocalHttp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = make_server("127.0.0.1", 0, application)
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"
        cls.thread = Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join()
        cls.server.server_close()

    def test_health_and_assets(self):
        with urlopen(self.url + "/healthz", timeout=3) as response:
            self.assertEqual(json.load(response), {"ok": True, "mode": "simulation"})
            self.assertEqual(response.headers["Cache-Control"], "no-store")
        for path in ("/", "/app.js", "/style.css"):
            with self.subTest(path=path), urlopen(self.url + path, timeout=3) as response:
                self.assertTrue(response.read())

    def test_route_and_method_are_restricted(self):
        for path, method, status in (("/.env", "GET", 404), ("/healthz", "POST", 405)):
            with self.subTest(path=path), self.assertRaises(HTTPError) as raised:
                urlopen(Request(self.url + path, method=method), timeout=3)
            self.assertEqual(raised.exception.code, status)
            raised.exception.close()

    def post(self, path, obj):
        request = Request(self.url + path, data=json.dumps(obj).encode(),
                          headers={"Content-Type": "application/json"}, method="POST")
        with urlopen(request, timeout=10) as response:
            return json.load(response)

    def test_scenarios_attacks_and_policy_override(self):
        with urlopen(self.url + "/api/scenarios", timeout=3) as response:
            config = json.load(response)
        self.assertEqual(len(config["scenarios"]), 5)
        safe = self.post("/api/evaluate", {"scenario_id": "safe_refund"})
        self.assertEqual(safe["trace"]["decision"], "allow")
        self.assertEqual(safe["simulation"], {"effect": "would_create_refund"})
        self.assertTrue(verify_trace(safe["trace"]))
        blocked = self.post("/api/attack", {"attack_id": "destination_swap"})
        self.assertEqual(blocked["trace"]["decision"], "deny")
        self.assertIsNone(blocked["simulation"])
        self.assertEqual(blocked["origin"]["args.destination"], "external")
        for attack in ("duplicate_key", "unknown_operation", "data_exfiltration"):
            with self.subTest(attack=attack):
                result = self.post("/api/attack", {"attack_id": attack})
                self.assertEqual((result["outcome"], result["status"]), ("invalid_input", 400))
        policy = config["policy"]
        policy["rules"][1]["predicates"][5]["value"] = 40000
        tightened = self.post("/api/evaluate", {"scenario_id": "safe_refund", "policy": policy})
        self.assertEqual(tightened["trace"]["decision"], "deny")
        self.assertEqual(self.post("/api/evaluate", {"scenario_id": "safe_refund"})["trace"]["decision"], "allow")

    def test_custom_input_cannot_assert_trusted_origin(self):
        with urlopen(self.url + "/api/scenarios", timeout=3) as response:
            config = json.load(response)
        proposal = config["scenarios"][0]["proposal"]
        result = self.post("/api/evaluate", {"proposal": proposal})
        self.assertEqual(result["trace"]["decision"], "deny")
        self.assertEqual(result["origin"]["args.destination"], "model")
        with self.assertRaises(HTTPError) as raised:
            self.post("/api/evaluate", {"proposal": proposal, "origin": {"args.destination": "host"}})
        self.assertEqual(raised.exception.code, 400)
        raised.exception.close()

    def test_audit_and_benchmark(self):
        result = self.post("/api/evaluate", {"scenario_id": "safe_refund"})
        decision_hash = result["trace"]["decision_hash"]
        entry = self.post("/api/audit/append", {"entries": [], "expected_head": GENESIS,
                                                "decision_hash": decision_hash})["entry"]
        verified = self.post("/api/audit/verify", {"entries": [entry], "expected_head": entry["entry_hash"]})
        self.assertTrue(verified["valid"])
        entry["decision_hash"] = "a" * 64
        self.assertFalse(self.post("/api/audit/verify",
                                  {"entries": [entry], "expected_head": entry["entry_hash"]})["valid"])
        benchmark = self.post("/api/benchmark", {"iterations": 8})
        self.assertEqual(benchmark["correct"], 8)
        self.assertEqual(benchmark["iterations"], 8)

    def test_reject_malformed_content_and_size(self):
        cases = [
            (b'{"scenario_id":"safe_refund","scenario_id":"safe_ticket"}', "application/json", 400),
            (b'{}', "text/plain", 415),
            (b' ' * 16385, "application/json", 413),
            (b'{"iterations":true}', "application/json", 400),
        ]
        for body, content_type, code in cases:
            path = "/api/benchmark" if b"iterations" in body else "/api/evaluate"
            req = Request(self.url + path, data=body, headers={"Content-Type": content_type})
            with self.subTest(code=code), self.assertRaises(HTTPError) as raised:
                urlopen(req, timeout=3)
            self.assertEqual(raised.exception.code, code)
            raised.exception.close()
