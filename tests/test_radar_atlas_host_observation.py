import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from test_identity_staging_atlas_release_pair import inspect, pair
from radar_atlas_release_pair import RADAR_CONFIG
from radar_atlas_activation import ActivationBlocked
from radar_atlas_host_observation import HostObservation, exact_callback, HOST

URL = "https://staging.cyberradar.shadowops.dpdns.org/?shadowops=central"


class ObservationTests(unittest.TestCase):
    def test_exact_attribute_not_substring(self):
        self.assertTrue(exact_callback('<html><body data-return-url="'+URL+'"></body></html>', URL))
        for html in ('<body> '+URL, '<body data-return-url="'+URL+'.evil">',
                     '<body data-return-url="'+URL+'" data-return-url="wrong">',
                     '<!-- <body data-return-url="'+URL+'"> -->',
                     '<body data-return-url="'+URL+'"><body>'):
            self.assertFalse(exact_callback(html, URL))

    def test_fixed_observation_and_public_callbacks(self):
        calls = []
        def run(args, *, timeout):
            calls.append(args)
            if args[:2] == ["docker","ps"]:
                return "a"*64+"\n"
            if args[:2] == ["docker","inspect"]:
                return json.dumps(inspect(RADAR_CONFIG))
            if args[-1] == HOST+"/api/identity/release":
                return json.dumps({"service":"shadowops-identity","environment":"staging","source_sha":"c"*40})+"\n200"
            if args[-1] == HOST+"/login?app=cyberradar":
                return '<body data-return-url="'+URL+'">\n200'
            raise AssertionError("Unexpected command")
        host = HostObservation(run)
        self.assertEqual(host.observe(),pair(RADAR_CONFIG))
        self.assertEqual(host.public_sha(),"c"*40)
        self.assertTrue(host.callbacks_ready({"cyberradar":URL}))
        for cmd in calls[2:]:
            self.assertEqual(cmd[:2],["curl","-q"])
            self.assertNotIn("--location",cmd)
            self.assertIn("=https",cmd)
        with self.assertRaises(ActivationBlocked):
            host.callbacks_ready({"cyberradar":URL+".evil"})
        self.assertEqual(len(calls),4)

    def test_reject_redirect_ambiguous_container_and_wrong_environment(self):
        for result in ("<body>\n302","<body>\n204","<body>"):
            with self.assertRaises(ActivationBlocked):
                HostObservation(lambda *a, **k:result).callbacks_ready({"cyberradar":URL})
        with self.assertRaises(ActivationBlocked):
            HostObservation(lambda *a, **k:"a"*64+"\n"+"b"*64).observe()
        body=json.dumps({"service":"shadowops-identity","environment":"production","source_sha":"c"*40})+"\n200"
        with self.assertRaises(ActivationBlocked):
            HostObservation(lambda *a, **k:body).public_sha()


if __name__ == "__main__":
    unittest.main()
