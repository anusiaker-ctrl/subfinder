import csv
import io
import json
import mailbox
import os
import tempfile
import threading
import unittest
from email.message import EmailMessage
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from core import Store, ProviderError, brave_pages, clean_url, export_csv, import_mbox, import_metadata, manual_entry, scan
from subfinder import LocalServer


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(Path(self.temp.name) / 'data')
        self.item = self.store.add_identity('email', 'sample@example.com')

    def test_duplicates_review_and_deletion(self):
        row, created = manual_entry(self.store, self.item['id'], 'Example', 'account', 'https://example.com')
        self.assertTrue(created)
        self.store.review(row, 'confirmed', 'My account')
        row2, created = manual_entry(self.store, self.item['id'], 'Example', 'account', 'https://example.com/#fragment')
        self.assertEqual(row, row2)
        self.assertFalse(created)
        self.assertEqual(self.store.findings()[0]['status'], 'confirmed')
        self.assertEqual(self.store.findings()[0]['note'], 'My account')
        self.store.delete_identity(self.item['id'])
        self.assertEqual(self.store.findings(), [])

    def test_distinct_subscription_types(self):
        for kind in ('account', 'newsletter', 'subscription'):
            manual_entry(self.store, self.item['id'], 'Example', kind, 'https://example.com')
        self.assertEqual(len(self.store.findings()), 3)

    def test_reject_unsafe_urls(self):
        for bad in ['javascript:alert(1)', 'https://user:pass@example.com', 'https://a.com/\nabc', 'https://a.com\\@b.com']:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                clean_url(bad)

    def test_csv_formula_prevention(self):
        manual_entry(self.store, self.item['id'], '=SUM(1,2)', 'account', note=' @foo')
        row = next(csv.DictReader(io.StringIO(export_csv(self.store))))
        self.assertTrue(row['service'].startswith("'="))
        self.assertTrue(row['note'].startswith("' "))

    def test_mbox_only_matching_list_metadata(self):
        path = Path(self.temp.name) / 'input.mbox'
        box = mailbox.mbox(path)
        for to, list_id, date in [('sample@example.com', 'Test <test.example.com>', 'Tue, 01 Dec 2026 10:00:00 +0000'), ('sample@example.com', 'Test <test.example.com>', 'Mon, 30 Nov 2026 10:00:00 +0000'), ('other@example.com', 'Other <other.example.com>', 'Tue, 01 Dec 2026 10:00:00 +0000')]:
            msg = EmailMessage(); msg['From'] = 'Example Newsletter <news@example.com>'; msg['To'] = to
            msg['List-ID'] = list_id; msg['Date'] = date; msg['List-Unsubscribe'] = '<https://example.com/remove?token=SECRET>'
            msg.set_content('PRIVATE BODY'); box.add(msg)
        box.close()
        result = import_mbox(self.store, path)
        self.assertEqual(result, {'inspected':3,'matched':2,'added':1})
        self.assertEqual(import_mbox(self.store, path)['added'], 0)
        row = self.store.findings()[0]
        self.assertEqual(row['kind'], 'newsletter')
        self.assertTrue(row['first_seen'].startswith('2026-11-30'))
        self.assertTrue(row['last_seen'].startswith('2026-12-01'))
        self.assertNotIn('SECRET', str(row)); self.assertNotIn('PRIVATE BODY', str(row))

    def test_csv_requires_metadata_only(self):
        path = Path(self.temp.name) / 'bad.csv'
        path.write_text('identifier,identifier_kind,service,kind,password\nsample@example.com,email,Example,account,secret\n')
        with self.assertRaises(ValueError): import_metadata(self.store, path)
        self.assertEqual(self.store.findings(), [])
        path.write_text('identifier,identifier_kind,service,kind,url\nsample@example.com,email,Example,account,https://example.com/\n')
        self.assertEqual(import_metadata(self.store, path)['added'], 1)

    def test_brave_ephemeral_default_and_retention_opt_in(self):
        self.store.add_identity('username', 'sample_handle')
        def fake(url, headers, **kwargs):
            self.assertIn('api.search.brave.com', url)
            self.assertIn('X-Subscription-Token', headers)
            return {'query':{'more_results_available':False},'web':{'results':[{'url':'https://example.com/s','title':'Example'}]}}
        result = scan(self.store, ['brave'], pages=2, get=fake, keys={'brave':'fake'}, pause=lambda _:None)
        self.assertEqual(result['requests'], 6)
        self.assertEqual(len(result['live']), 2)
        self.assertEqual(self.store.findings(), [])
        result = scan(self.store, ['brave'], get=fake, keys={'brave':'fake'}, pause=lambda _:None, store_brave=True)
        self.assertEqual(result['added'], 2)
        self.assertEqual(result['live'], [])
        self.assertEqual(len(self.store.findings()), 2)
        self.assertEqual(scan(self.store, ['brave'], get=fake, keys={'brave':'fake'}, pause=lambda _:None, store_brave=True)['added'], 0)

    def test_brave_pagination(self):
        requests = []
        def fake(url, headers, **kwargs):
            requests.append(url)
            return {'query':{'more_results_available':True}, 'web':{'results':[]}}
        list(brave_pages(self.item, 'fake', 3, ('de',), fake))
        self.assertEqual(len(requests), 3)
        self.assertIn('offset=2', requests[-1]); self.assertIn('%22sample%40example.com%22', requests[-1])

    def test_hibp_email_only_and_partial_error(self):
        self.store.add_identity('username','sample_handle')
        def fake(url, headers, **kwargs):
            if 'brave' in url: raise ProviderError('Limit API', stop=True)
            self.assertIn('sample%40example.com', url)
            self.assertTrue(kwargs['not_found_empty'])
            return [{'Name':'Sample','Title':'Sample Service','Domain':'example.com','BreachDate':'2020-01-01','IsVerified':True}]
        result = scan(self.store, ['brave','hibp'], get=fake, keys={'brave':'fake','hibp':'fake'}, pause=lambda _:None)
        self.assertEqual(result['requests'],2)
        self.assertEqual(result['added'],1)
        self.assertEqual(len(result['errors']),1)
        self.assertEqual(self.store.findings()[0]['kind'],'breach')
        self.assertEqual(self.store.scans()[0]['requests'],2)


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name) / 'data')
        self.server = LocalServer(('127.0.0.1',0),self.store)
        self.thread = threading.Thread(target=self.server.serve_forever,daemon=True); self.thread.start()
        self.origin = self.server.origin
        self.addCleanup(self.cleanup)

    def cleanup(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join(); self.temp.cleanup()

    def request(self,path,body=None,token=True,headers=None):
        h = {'X-Subfinder-Token':self.server.token} if token else {}
        h.update(headers or {})
        data = None
        if body is not None:
            data=json.dumps(body).encode(); h['Content-Type']='application/json'
        with urlopen(Request(self.origin+path, data=data, headers=h),timeout=3) as response:
            return response.read(),response.headers

    def test_session_and_origin(self):
        page, headers = self.request('/',token=False)
        self.assertIn(self.server.token.encode(),page)
        self.assertIn('frame-ancestors',headers['Content-Security-Policy'])
        for headers, token in [({}, False), ({'Origin':'https://evil.example'}, True), ({'Host':'evil.example'}, True)]:
            with self.subTest(headers=headers),self.assertRaises(HTTPError) as err:
                self.request('/api/state',headers=headers,token=token)
            self.assertEqual(err.exception.code,403)

    def test_manual_end_to_end_and_export(self):
        for value in (False, True):
            body={'kind':'username','value':'sample_handle','own':value}
            if not value:
                with self.assertRaises(HTTPError): self.request('/api/identifiers',body)
            else: item=json.loads(self.request('/api/identifiers',body)[0])
        row=json.loads(self.request('/api/manual',{'identity_id':item['id'],'kind':'account','service':'Example','url':'https://example.com'})[0])
        self.request('/api/review',{'id':row['id'],'status':'confirmed','note':'checked'})
        state=json.loads(self.request('/api/state')[0]); self.assertEqual(state['findings'][0]['status'],'confirmed')
        content,headers=self.request('/api/export'); self.assertIn(b'checked',content); self.assertIn('subfinder.csv',headers['Content-Disposition'])

if __name__ == '__main__': unittest.main()
