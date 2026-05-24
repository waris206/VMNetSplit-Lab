import unittest

from vmnetsplit import compare_reports


def report(public_ip, local_ip, gateway, dns):
    return {
        "network": {
            "public_ip": public_ip,
            "local_ip": local_ip,
            "default_gateway": gateway,
            "dns_resolvers": dns,
        }
    }


class CompareReportsTests(unittest.TestCase):
    def test_pass_when_all_tracked_values_differ(self):
        host = report("198.51.100.10", "192.168.1.20", "192.168.1.1", ["1.1.1.1"])
        vm = report("203.0.113.25", "10.0.2.15", "10.0.2.2", ["9.9.9.9"])

        result = compare_reports(host, vm)

        self.assertEqual(result["status"], "pass")
        self.assertTrue(result["appears_successful"])

    def test_fail_when_public_ip_matches(self):
        host = report("198.51.100.10", "192.168.1.20", "192.168.1.1", ["1.1.1.1"])
        vm = report("198.51.100.10", "10.0.2.15", "10.0.2.2", ["9.9.9.9"])

        result = compare_reports(host, vm)

        self.assertEqual(result["status"], "fail")
        self.assertFalse(result["appears_successful"])
        self.assertFalse(result["checks"]["public_ip"]["different"])

    def test_fail_when_local_ip_matches(self):
        host = report("198.51.100.10", "192.168.1.20", "192.168.1.1", ["1.1.1.1"])
        vm = report("203.0.113.25", "192.168.1.20", "10.0.2.2", ["9.9.9.9"])

        result = compare_reports(host, vm)

        self.assertEqual(result["status"], "fail")
        self.assertFalse(result["appears_successful"])
        self.assertFalse(result["checks"]["local_ip"]["different"])

    def test_review_when_required_values_differ_but_dns_matches(self):
        host = report("198.51.100.10", "192.168.1.20", "192.168.1.1", ["1.1.1.1"])
        vm = report("203.0.113.25", "10.0.2.15", "10.0.2.2", ["1.1.1.1"])

        result = compare_reports(host, vm)

        self.assertEqual(result["status"], "review")
        self.assertFalse(result["appears_successful"])
        self.assertFalse(result["checks"]["dns_resolvers"]["different"])

    def test_unknown_when_required_values_are_missing(self):
        host = report(None, "192.168.1.20", "192.168.1.1", ["1.1.1.1"])
        vm = report("203.0.113.25", "10.0.2.15", "10.0.2.2", ["9.9.9.9"])

        result = compare_reports(host, vm)

        self.assertEqual(result["status"], "unknown")
        self.assertFalse(result["appears_successful"])


if __name__ == "__main__":
    unittest.main()
