import unittest

from threatlens_ml.schema import FEATURE_NAMES, flow_to_features, validate_features


class SchemaTests(unittest.TestCase):
    def test_flow_projection_excludes_identifiers(self):
        flow = {name: 1 for name in FEATURE_NAMES}
        flow.update({"flow_id": "f-1", "source_ip": "10.0.0.1", "start_ts_sec": 10})
        self.assertEqual(set(flow_to_features(flow)), set(FEATURE_NAMES))

    def test_schema_rejects_forbidden_input(self):
        values = {name: 0 for name in FEATURE_NAMES}
        values["source_ip"] = "10.0.0.1"
        with self.assertRaises(ValueError):
            validate_features(values)


if __name__ == "__main__":
    unittest.main()
