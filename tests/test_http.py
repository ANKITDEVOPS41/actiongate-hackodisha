import json
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from threading import Thread
from wsgiref.simple_server import make_server

from app import application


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
