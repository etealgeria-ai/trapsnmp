"""Gateway-side acquisition checks (install the repository's requirements first)."""
import importlib
import os
import unittest
from unittest.mock import patch

from trapsnmp.reliability import IncompleteTable, env_int


class ConfigTests(unittest.TestCase):
    def test_default_and_override(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(env_int('LIMIT', 7, 1, 21), 7)
        with patch.dict(os.environ, {'LIMIT': '12'}):
            self.assertEqual(env_int('LIMIT', 7, 1, 21), 12)

    def test_invalid_override(self):
        for value in ('0', '22', 'bad'):
            with self.subTest(value=value), patch.dict(os.environ, {'LIMIT': value}):
                with self.assertRaises(ValueError):
                    env_int('LIMIT', 7, 1, 21)


class AcquisitionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        try:
            radios = importlib.import_module("trapsnmp.radios")
        except ModuleNotFoundError as exc:
            if exc.name == 'trapsnmp.radios' or (exc.name and exc.name.split('.')[0] == 'pysnmp'):
                self.skipTest('Full patched repository and SNMP dependencies required')
            raise
        self.radios = radios

    @staticmethod
    async def stream(count):
        for index in range(count):
            yield None, 0, 0, [((1, 3, 6, 1, 4, 1, index), index)]

    async def test_complete_walk(self):
        rows = await self.radios._collect(self.stream(3), 3)
        self.assertEqual(len(rows), 3)

    async def test_overflow_is_not_a_complete_inventory(self):
        with self.assertRaises(IncompleteTable):
            await self.radios._collect(self.stream(4), 3)

    async def test_endpoint_capacity(self):
        r = self.radios
        self.assertGreaterEqual(r.walk_limit(r.ENDPOINT_COLUMNS, r.ENDPOINT_SLOTS), 12288)


if __name__ == '__main__':
    unittest.main()
