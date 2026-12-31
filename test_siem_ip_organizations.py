import gzip
from pathlib import Path
import tempfile
import unittest

from siem_dashboard import display_value
from siem_ip_organizations import build_database, lookup_organizations


class OrganizationTests(unittest.TestCase):
    def test_local_lookup_respects_range_boundaries_and_excludes_private_ips(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "ranges.tsv.gz"
            destination = Path(folder) / "organizations.db"
            with gzip.open(source, "wt", encoding="utf-8") as out:
                out.write("8.8.8.0\t8.8.8.255\t15169\tUS\tGoogle\n")
                out.write("192.168.1.0\t192.168.1.255\t1\tXX\tShould not be used\n")
                out.write("2606:4700::\t2606:4700::ffff\t13335\tUS\tCloudflare\n")
            build_database(source, destination)
            result = lookup_organizations(destination, ("8.8.8.255", "8.8.9.0", "192.168.1.97",
                                                        "2606:4700::1", "224.0.0.1", "fe80::1"))
            self.assertEqual(result, {"8.8.8.255": {"asn": 15169, "organization": "Google"},
                                      "2606:4700::1": {"asn": 13335, "organization": "Cloudflare"}})
            self.assertIn('data-organization-ip="8.8.8.255"', display_value("8.8.8.255"))
            self.assertNotIn("data-organization-ip", display_value("192.168.1.97"))
