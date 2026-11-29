import json
import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from trapsnmp.durable_queue import DurableQueue, QueueFull


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / 'queue.sqlite3'
        self.q = DurableQueue(self.path, 3)

    def tearDown(self):
        self.tmp.cleanup()

    def test_fifo_restart_and_ack(self):
        a = self.q.put('A', 'N', {'number': 1})
        b = self.q.put('A', 'N', {'number': 2})
        q = DurableQueue(self.path, 3)
        row, payload = q.head('A', 'N')
        self.assertEqual(json.loads(payload)['eventId'], a)
        self.assertEqual(q.head('A', 'N'), (row, payload))
        q.acknowledge(row)
        row, payload = q.head('A', 'N')
        self.assertEqual(json.loads(payload)['eventId'], b)
        q.acknowledge(row)
        self.assertIsNone(q.head('A', 'N'))

    def test_destination_isolation(self):
        self.q.put('A', 'N', {'number': 1})
        self.q.put('B', 'N', {'number': 2})
        self.q.put('A', 'M', {'number': 3})
        self.assertEqual(self.q.counts('A', 'N'), (3, 1))
        self.assertEqual(json.loads(self.q.head('B', 'N')[1])['number'], 2)
        self.assertEqual(json.loads(self.q.head('A', 'M')[1])['number'], 3)

    def test_capacity_no_eviction(self):
        for n in range(3): self.q.put('A', 'N', {'number': n})
        with self.assertRaises(QueueFull): self.q.put('A', 'N', {'number': 99})
        self.assertEqual(self.q.counts('A', 'N'), (3, 3))
        self.assertEqual(json.loads(self.q.head('A', 'N')[1])['number'], 0)

    def test_legacy_migration_is_idempotent(self):
        path = Path(self.tmp.name) / 'legacy.json'
        path.write_text(json.dumps([json.dumps({'number': 1})]), encoding='utf-8')
        self.assertEqual(self.q.import_legacy(path, 'A', 'N'), 1)
        row, _ = self.q.head('A', 'N')
        self.q.acknowledge(row)
        self.assertEqual(self.q.import_legacy(path, 'A', 'N'), 0)
        self.assertTrue(path.exists())

    def test_concurrent_capacity(self):
        def put(n):
            try: self.q.put('A','N',{'number':n}); return True
            except QueueFull: return False
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(put, range(12)))
        self.assertEqual(sum(results),3)
        self.assertEqual(self.q.counts('A','N'),(3,3))

    def test_malformed_legacy_does_not_import(self):
        path = Path(self.tmp.name) / 'legacy.json'
        path.write_text('["bad json"]', encoding='utf-8')
        with self.assertRaises(ValueError): self.q.import_legacy(path,'A','N')
        self.assertEqual(self.q.counts('A','N'),(0,0))

if __name__ == '__main__': unittest.main()
