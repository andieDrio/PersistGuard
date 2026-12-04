import unittest

from persistguard.alerts import format_alert_id, parse_alert_id_sequence


class AlertIdentifierTests(unittest.TestCase):
    def test_alert_identifiers_start_at_one_and_pad_to_two_digits(self):
        self.assertEqual(format_alert_id(1), "AID-01")
        self.assertEqual(format_alert_id(2), "AID-02")
        self.assertEqual(format_alert_id(9), "AID-09")
        self.assertEqual(format_alert_id(10), "AID-10")
        self.assertEqual(format_alert_id(100), "AID-100")

    def test_alert_identifier_parser_is_case_insensitive_and_rejects_invalid_values(self):
        self.assertEqual(parse_alert_id_sequence("AID-01"), 1)
        self.assertEqual(parse_alert_id_sequence("aid-12"), 12)
        self.assertIsNone(parse_alert_id_sequence(None))
        for value in ("", "AID-1", "AID-00", "AID-ABC", "AID-01-extra"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse_alert_id_sequence(value)
