import os
import queue
import sys
import tempfile
import time
import types
import unittest
from unittest import mock


_TEMP_VOLATILE_DB = tempfile.NamedTemporaryFile(suffix='.sqlite', delete=False)
_TEMP_VOLATILE_DB.close()
_TEMP_CONFIG = tempfile.NamedTemporaryFile('w', suffix='.conf', delete=False)
_TEMP_CONFIG.write('[dhcpy6d]\n')
_TEMP_CONFIG.write('interface = eth0\n')
_TEMP_CONFIG.write('ignore_interface = yes\n')
_TEMP_CONFIG.write('store_config = none\n')
_TEMP_CONFIG.write(f'store_sqlite_volatile = {_TEMP_VOLATILE_DB.name}\n')
_TEMP_CONFIG.flush()
_TEMP_CONFIG.close()

_ORIGINAL_ARGV = list(sys.argv)
sys.argv = [sys.argv[0], '--config', _TEMP_CONFIG.name]

_dns = types.ModuleType('dns')
_dns_resolver = types.ModuleType('dns.resolver')
_dns_tsigkeyring = types.ModuleType('dns.tsigkeyring')


class _DummyResolver:
    def __init__(self):
        self.nameservers = []


class _DummyDnsError(Exception):
    pass


_dns_resolver.Resolver = _DummyResolver
_dns_resolver.NoAnswer = _DummyDnsError
_dns_resolver.NoNameservers = _DummyDnsError
_dns_tsigkeyring.from_text = lambda *_args, **_kwargs: {}
_dns.resolver = _dns_resolver
_dns.tsigkeyring = _dns_tsigkeyring
sys.modules.setdefault('dns', _dns)
sys.modules.setdefault('dns.resolver', _dns_resolver)
sys.modules.setdefault('dns.tsigkeyring', _dns_tsigkeyring)

_ORIGINAL_CHOWN = os.chown
os.chown = lambda *_args, **_kwargs: None

import dhcpy6d.storage as storage
from dhcpy6d.storage.sqlite import SQLite
from dhcpy6d.storage.store import Store
from dhcpy6d.storage import QueryQueue

os.chown = _ORIGINAL_CHOWN
sys.argv = _ORIGINAL_ARGV


def tearDownModule():
    try:
        from dhcpy6d.storage import close_stores
        close_stores()
    finally:
        for path in (_TEMP_CONFIG.name, _TEMP_VOLATILE_DB.name):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass


class VolatileStoreBatchTest(unittest.TestCase):
    @staticmethod
    def transaction():
        return types.SimpleNamespace(
            client=types.SimpleNamespace(
                addresses=[
                    types.SimpleNamespace(
                        ADDRESS='20010db8000000000000000000000001',
                        PREFERRED_LIFETIME=5400, VALID_LIFETIME=7200,
                        TYPE='fixed', CATEGORY='fixed', IA_TYPE='na',
                    ),
                    types.SimpleNamespace(
                        ADDRESS='20010db8000000000000000000000002',
                        PREFERRED_LIFETIME=5400, VALID_LIFETIME=7200,
                        TYPE='fixed', CATEGORY='fixed', IA_TYPE='na',
                    ),
                ],
                prefixes=[], hostname='paperless', client_class='default_eth0',
            ),
            last_message_received_type=3, mac='02:00:c0:a8:00:02',
            duid='0001000130750a150200c0a80002', iaid='c0a80002',
        )

    def test_store_batches_address_writes(self):
        store = object.__new__(Store)
        batches = []
        store.table_leases = 'leases'
        store.table_prefixes = 'prefixes'
        store.query = lambda _query: []
        store.query_batch = lambda queries: batches.append(tuple(queries))
        Store.store(store, self.transaction(), now=100)

        self.assertEqual(len(batches), 1)
        self.assertEqual(len(batches[0]), 2)
        self.assertTrue(all(query.startswith('INSERT INTO leases') for query in batches[0]))

    def test_store_deduplicates_address_writes_in_one_batch(self):
        store = object.__new__(Store)
        batches = []
        store.table_leases = 'leases'
        store.table_prefixes = 'prefixes'
        store.query = lambda _query: []
        store.query_batch = lambda queries: batches.append(tuple(queries))
        transaction = self.transaction()
        transaction.client.addresses.append(transaction.client.addresses[0])

        Store.store(store, transaction, now=100)

        self.assertEqual(len(batches), 1)
        self.assertEqual(len(batches[0]), 2)

    def test_store_deduplicates_prefix_writes_in_one_batch(self):
        store = object.__new__(Store)
        batches = []
        store.table_leases = 'leases'
        store.table_prefixes = 'prefixes'
        store.query = lambda _query: []
        store.query_batch = lambda queries: batches.append(tuple(queries))
        transaction = self.transaction()
        prefix = types.SimpleNamespace(
            PREFIX='20010db8000000000000000000000000', LENGTH='64',
            PREFERRED_LIFETIME=5400, VALID_LIFETIME=7200,
            TYPE='fixed', CATEGORY='fixed',
        )
        transaction.client.addresses = []
        transaction.client.prefixes = [prefix, prefix]

        Store.store(store, transaction, now=100)

        self.assertEqual(len(batches), 1)
        self.assertEqual(len(batches[0]), 1)
        self.assertTrue(batches[0][0].startswith('INSERT INTO prefixes'))

    def test_store_queues_write_batch_without_waiting(self):
        store = object.__new__(Store)
        batches = []
        store.table_leases = 'leases'
        store.table_prefixes = 'prefixes'
        store.query = lambda _query: []
        store.query_batch = lambda _queries: self.fail('synchronous write used')
        store.query_batch_async = lambda queries, callback=None: batches.append(tuple(queries))

        Store.store(store, self.transaction(), now=100, wait_for_writes=False)

        self.assertEqual(len(batches), 1)
        self.assertEqual(len(batches[0]), 2)

    def test_async_advertised_lease_is_reserved_before_sqlite_commit(self):
        store = object.__new__(Store)
        store.table_leases = 'leases'
        store.table_prefixes = 'prefixes'
        store.query = lambda _query: []
        store.query_batch_async = lambda _queries, callback=None: None
        transaction = self.transaction()
        transaction.last_message_received_type = 1
        transaction.client.addresses[0].CATEGORY = 'random'
        transaction.client.addresses[0].TYPE = 'dynamic'

        Store.store(store, transaction, now=100, wait_for_writes=False)

        self.assertEqual(
            Store.check_advertised_lease(store, transaction, category='random', atype='dynamic'),
            '20010db8000000000000000000000001',
        )

    def test_advertised_lease_reservation_ignores_empty_addresses(self):
        store = object.__new__(Store)
        transaction = self.transaction()
        transaction.last_message_received_type = 1
        transaction.client.addresses[0].ADDRESS = None
        transaction.client.addresses[0].CATEGORY = 'random'
        transaction.client.addresses[0].TYPE = 'dynamic'
        transaction.client.addresses[1].CATEGORY = 'random'
        transaction.client.addresses[1].TYPE = 'dynamic'

        Store.reserve_advertised_leases(store, transaction)

        self.assertEqual(
            Store.check_advertised_lease(store, transaction, category='random', atype='dynamic'),
            '20010db8000000000000000000000002',
        )

    def test_async_query_does_not_create_an_answer(self):
        query_queue = queue.Queue()
        answer_queue = queue.Queue()
        store = object.__new__(Store)
        store.query_queue = query_queue
        store.answer_queue = answer_queue
        calls = []
        worker_store = types.SimpleNamespace(
            db_query=lambda query: calls.append(query) or [],
        )
        worker = QueryQueue(store_type=worker_store,
                            query_queue=query_queue,
                            answer_queue=answer_queue)
        worker.start()

        store.query_async('UPDATE leases SET active = 1')

        deadline = time.monotonic() + 1
        while not calls and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(calls, ['UPDATE leases SET active = 1'])
        self.assertTrue(answer_queue.empty())

    def test_async_batch_uses_the_backend_batch_interface(self):
        query_queue = queue.Queue()
        answer_queue = queue.Queue()
        store = object.__new__(Store)
        store.query_queue = query_queue
        store.answer_queue = answer_queue
        calls = []
        worker_store = types.SimpleNamespace(
            db_query=lambda query: calls.append(('query', query)) or [],
            db_query_batch=lambda queries: calls.append(('batch', queries)) or [],
        )
        worker = QueryQueue(store_type=worker_store,
                            query_queue=query_queue,
                            answer_queue=answer_queue)
        worker.start()

        store.query_batch_async(['UPDATE leases SET active = 1'])

        deadline = time.monotonic() + 1
        while not calls and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(calls, [('batch', ['UPDATE leases SET active = 1'])])

    def test_store_async_queues_complete_lease_work(self):
        store = object.__new__(Store)
        store.query_queue = queue.Queue()
        transaction = self.transaction()

        Store.store_async(store, transaction, now=100)

        queued = store.query_queue.get_nowait()
        self.assertIsInstance(queued, storage.AsyncStore)
        self.assertIs(queued.transaction, transaction)

    def test_async_store_runs_without_creating_an_answer(self):
        query_queue = queue.Queue()
        answer_queue = queue.Queue()
        calls = []
        transaction = self.transaction()
        worker_store = types.SimpleNamespace(
            db_query=lambda query: calls.append(('query', query)) or [],
            db_query_batch=lambda queries: calls.append(('batch', queries)) or [],
            store=lambda transaction, now, query_function, batch_function:
                calls.append(('store', transaction, now, query_function, batch_function)) or True,
        )
        worker = QueryQueue(store_type=worker_store,
                            query_queue=query_queue,
                            answer_queue=answer_queue)
        worker.start()

        query_queue.put(storage.AsyncStore(transaction, 100))

        deadline = time.monotonic() + 1
        while not calls and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(calls[0][0:3], ('store', transaction, 100))
        self.assertTrue(answer_queue.empty())

    def test_query_returns_database_failure_without_retrying(self):
        query = 'SELECT unavailable'
        store = object.__new__(Store)
        store.query_queue = queue.Queue()
        store.answer_queue = queue.Queue()
        store.answers = {}
        store.answer_queue.put({query: None})

        self.assertIsNone(Store.query(store, query))
        self.assertEqual(store.query_queue.qsize(), 1)

    def test_sqlite_initial_schema_is_committed_before_return(self):
        import sqlite3

        with tempfile.NamedTemporaryFile(suffix='.sqlite') as database:
            store = object.__new__(SQLite)
            Store.__init__(store, queue.Queue(), queue.Queue())
            store.db_module = sqlite3
            store.connection = sqlite3.connect(database.name)
            store.cursor = store.connection.cursor()
            store.query = store.db_query

            SQLite.check_storage(store)

            with sqlite3.connect(database.name) as initialized:
                self.assertEqual(
                    initialized.execute(
                        "SELECT item_value FROM meta WHERE item_key = 'version'"
                    ).fetchone(),
                    (str(Store.VOLATILE_SCHEMA_VERSION),),
                )
                self.assertIn('leases', {
                    row[0] for row in initialized.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    )
                })
            store.close()

    def test_sqlite_initialization_failure_is_propagated(self):
        import sqlite3

        store = object.__new__(SQLite)
        Store.__init__(store, queue.Queue(), queue.Queue())
        store.connection = sqlite3.connect(':memory:')
        store.connected = True

        with mock.patch.object(Store, 'check_storage', side_effect=RuntimeError('schema failure')):
            with self.assertRaisesRegex(RuntimeError, 'schema failure'):
                SQLite.check_storage(store)

        self.assertFalse(store.connected)
        store.close()

    def test_sqlite_batch_rolls_back_all_writes_on_integrity_error(self):
        import sqlite3

        store = object.__new__(SQLite)
        store.db_module = sqlite3
        store.connection = sqlite3.connect(':memory:')
        store.cursor = store.connection.cursor()
        store.db_connect = lambda: False
        store.cursor.execute('CREATE TABLE leases (address TEXT PRIMARY KEY)')

        result = store.db_query((
            "INSERT INTO leases VALUES ('20010db8000000000000000000000001')",
            "INSERT INTO leases VALUES ('20010db8000000000000000000000001')",
        ))

        self.assertEqual(result, 'INSERT_ERROR')
        self.assertEqual(store.cursor.execute('SELECT * FROM leases').fetchall(), [])

    def test_sqlite_batch_rolls_back_all_writes_on_other_errors(self):
        import sqlite3

        store = object.__new__(SQLite)
        store.db_module = sqlite3
        store.connection = sqlite3.connect(':memory:')
        store.cursor = store.connection.cursor()
        store.db_connect = lambda: False
        store.cursor.execute('CREATE TABLE leases (address TEXT PRIMARY KEY)')

        result = store.db_query((
            "INSERT INTO leases VALUES ('20010db8000000000000000000000001')",
            'INSERT INTO missing_table VALUES (1)',
        ))

        self.assertIsNone(result)
        self.assertEqual(store.cursor.execute('SELECT * FROM leases').fetchall(), [])
