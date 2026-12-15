"""Public contract smoke only. No path, VPN status or user IP assertion."""
import json
import os
import unittest
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


@unittest.skipUnless(os.environ.get("MULLVAD_ONLINE") == "1", "requires MULLVAD_ONLINE=1")
class CheckContract(unittest.TestCase):
    def test_public_exit_check_schema(self):
        with urllib.request.build_opener(NoRedirect).open("https://am.i.mullvad.net/json", timeout=10) as response:
            self.assertEqual(response.status, 200)
            body = response.read(16385)
            self.assertLessEqual(len(body), 16384)
            parsed = json.loads(body)
            self.assertTrue(type(parsed) is dict)
            self.assertTrue(type(parsed.get("mullvad_exit_ip")) is bool)
            name = parsed.get("mullvad_exit_ip_hostname")
            self.assertTrue(name is None or isinstance(name, str))
            print("Exit API status 200, boolean present, hostname present:", name is not None)
