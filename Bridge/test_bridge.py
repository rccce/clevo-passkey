import http.client
import json
import threading
import unittest

from bridge import Service, mac

class BridgeTest(unittest.TestCase):
    def setUp(self):
        self.key = b"Q" * 32
        self.positive = True
        self.calls = 0

        def gate():
            self.calls += 1
            return self.positive

        self.service = Service(gate, self.key, 0)
        self.thread = threading.Thread(target=self.service.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.service.shutdown()
        self.thread.join()
        self.service.server_close()

    def ask(self, nonce=b"n"*32, binding=b"b"*32, secret=None, origin=None):
        sig = mac(secret or self.key, b"clevo-request-v1\0", nonce, binding)
        connection = http.client.HTTPConnection("127.0.0.1", self.service.server_port, timeout=3)
        headers = {"Content-Type":"application/json"}
        if origin is not None:
            headers["Origin"] = origin
        try:
            connection.request("POST", "/verify", json.dumps(
                {"nonce":nonce.hex(), "binding":binding.hex(), "mac":sig}), headers)
            reply = connection.getresponse()
            raw = reply.read()
            return reply.status, json.loads(raw) if raw else None
        finally:
            connection.close()

    def test_verified_reply_and_replay(self):
        code, body = self.ask()
        self.assertEqual(code, 200)
        self.assertTrue(body["ok"])
        self.assertEqual(body["mac"], mac(self.key, b"clevo-response-v1\0", b"n"*32, b"b"*32, b"\x01"))
        self.assertEqual(self.ask(binding=b"x"*32)[0], 409)
        self.assertEqual(self.calls, 1)

    def test_web_origin_and_wrong_key_do_not_touch_reader(self):
        self.assertEqual(self.ask(origin="http://localhost:8080")[0], 403)
        self.assertEqual(self.ask(secret=b"x"*32)[0], 403)
        self.assertEqual(self.calls, 0)

    def test_negative_does_not_authorize(self):
        self.positive = False
        code, body = self.ask()
        self.assertEqual(code, 200)
        self.assertIs(body["ok"], False)
        self.assertNotEqual(body["mac"], mac(self.key, b"clevo-response-v1\0", b"n"*32, b"b"*32, b"\x01"))
        self.assertEqual(self.ask()[0], 409)
        self.assertEqual(self.calls, 1)

    def test_expiry_and_attempt_limit(self):
        for i in range(4):
            self.assertEqual(self.ask(nonce=bytes([i])*32)[0], 200)
        self.assertEqual(self.ask(nonce=b"x"*32)[0], 409)
        self.service.deadline = 0
        self.assertEqual(self.ask(nonce=b"z"*32)[0], 409)
        self.assertEqual(self.calls, 4)

if __name__ == "__main__":
    unittest.main()
