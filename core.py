"""Local data model and read-only search integrations for Subfinder."""
from __future__ import annotations

import csv
import email.utils
import hashlib
import io
import json
import mailbox
import os
import re
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

VERSION = '0.1.0'
STATUSES = ('review', 'confirmed', 'rejected', 'closed')
KINDS = ('profile', 'account', 'newsletter', 'subscription', 'breach', 'mention')
SOURCES = ('manual', 'mail', 'metadata', 'brave', 'hibp')
EMAIL = re.compile(r'^[^\s@"<>\x00-\x1f]+@[^\s@"<>\x00-\x1f]+\.[^\s@"<>\x00-\x1f]+$')
USER = re.compile(r'^[\w.\-+]{1,100}$', re.UNICODE)


def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def identity(value, kind):
    value = str(value).strip()
    if kind == 'email' and len(value) <= 254 and EMAIL.fullmatch(value):
        return value.casefold()
    if kind == 'username' and USER.fullmatch(value):
        return value.casefold()
    raise ValueError('Nieprawidłowy identyfikator. Użyj adresu e-mail lub nazwy użytkownika bez spacji.')


def clean_url(value):
    value = str(value or '').strip()
    if not value:
        return ''
    if len(value) > 4000 or any(ord(c) < 33 for c in value) or '\\' in value:
        raise ValueError('Nieprawidłowy adres URL.')
    p = urlsplit(value)
    if p.scheme.lower() not in ('http', 'https') or not p.hostname or p.username or p.password:
        raise ValueError('Użyj publicznego adresu http lub https bez danych logowania.')
    return urlunsplit((p.scheme.lower(), p.netloc.lower(), p.path or '/', p.query, ''))


def default_dir():
    return Path(os.environ.get('SUBFINDER_DATA_DIR', Path.home() / '.subfinder')).expanduser()


class Store:
    def __init__(self, directory=None):
        self.directory = Path(directory or default_dir()).expanduser()
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.directory.chmod(0o700)
        self.path = self.directory / 'subfinder.sqlite3'
        self.path.touch(mode=0o600, exist_ok=True)
        self.path.chmod(0o600)
        with self.db() as c:
            c.executescript('''
            CREATE TABLE IF NOT EXISTS identifiers (
                id INTEGER PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL,
                created TEXT NOT NULL, UNIQUE(kind,value)
            );
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY, identity_id INTEGER NOT NULL REFERENCES identifiers(id) ON DELETE CASCADE,
                source TEXT NOT NULL, kind TEXT NOT NULL, evidence_key TEXT NOT NULL,
                service TEXT NOT NULL, url TEXT NOT NULL, detail TEXT NOT NULL,
                first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'review', note TEXT NOT NULL DEFAULT '',
                UNIQUE(identity_id,source,evidence_key)
            );
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY, started TEXT NOT NULL, finished TEXT,
                providers TEXT NOT NULL, requests INTEGER NOT NULL DEFAULT 0,
                added INTEGER NOT NULL DEFAULT 0, errors TEXT NOT NULL DEFAULT '[]'
            );
            ''')

    @contextmanager
    def db(self):
        conn = sqlite3.connect(self.path, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA foreign_keys=ON')
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def add_identity(self, kind, value):
        value = identity(value, kind)
        with self.db() as c:
            c.execute('INSERT OR IGNORE INTO identifiers(kind,value,created) VALUES(?,?,?)', (kind, value, now()))
            return dict(c.execute('SELECT * FROM identifiers WHERE kind=? AND value=?', (kind, value)).fetchone())

    def identities(self):
        with self.db() as c:
            return [dict(r) for r in c.execute('SELECT * FROM identifiers ORDER BY kind,value')]

    def delete_identity(self, identity_id):
        with self.db() as c:
            c.execute('DELETE FROM identifiers WHERE id=?', (identity_id,))

    def put(self, identity_id, source, kind, evidence_key, service, url='', detail='', seen=None, status='review'):
        if source not in SOURCES or kind not in KINDS or status not in STATUSES:
            raise ValueError('Nieprawidłowy typ wpisu.')
        service = str(service).strip()[:250]
        if not service or not evidence_key:
            raise ValueError('Podaj nazwę serwisu.')
        url = clean_url(url)
        seen = seen or now()
        with self.db() as c:
            args = (identity_id, source, str(evidence_key)[:4096])
            row = c.execute('SELECT id FROM findings WHERE identity_id=? AND source=? AND evidence_key=?', args).fetchone()
            if row:
                c.execute('''UPDATE findings SET first_seen=min(first_seen,?), last_seen=max(last_seen,?),
                             service=?,url=?,detail=? WHERE id=?''', (seen, seen, service, url, str(detail)[:500], row['id']))
                return row['id'], False
            cursor = c.execute('''INSERT INTO findings(identity_id,source,kind,evidence_key,service,url,detail,first_seen,last_seen,status)
                                  VALUES(?,?,?,?,?,?,?,?,?,?)''', (*args[:2], kind, args[2], service, url, str(detail)[:500], seen, seen, status))
            return cursor.lastrowid, True

    def findings(self):
        with self.db() as c:
            return [dict(r) for r in c.execute('''SELECT f.*,i.value AS identifier,i.kind AS identifier_kind
                       FROM findings f JOIN identifiers i ON f.identity_id=i.id ORDER BY last_seen DESC,id DESC''')]

    def review(self, finding_id, status, note=''):
        if status not in STATUSES:
            raise ValueError('Nieprawidłowy status.')
        with self.db() as c:
            if not c.execute('UPDATE findings SET status=?,note=? WHERE id=?', (status, str(note)[:2000], finding_id)).rowcount:
                raise ValueError('Nie znaleziono wpisu.')

    def delete_finding(self, finding_id):
        with self.db() as c:
            c.execute('DELETE FROM findings WHERE id=?', (finding_id,))

    def scans(self):
        with self.db() as c:
            rows = [dict(r) for r in c.execute('SELECT * FROM scans ORDER BY id DESC LIMIT 20')]
        for row in rows:
            row['errors'] = json.loads(row['errors'])
        return rows

    def start_scan(self, providers):
        with self.db() as c:
            return c.execute('INSERT INTO scans(started,providers) VALUES(?,?)', (now(), ', '.join(providers))).lastrowid

    def finish_scan(self, scan_id, requests, added, errors):
        with self.db() as c:
            c.execute('UPDATE scans SET finished=?,requests=?,added=?,errors=? WHERE id=?', (now(), requests, added, json.dumps(errors, ensure_ascii=False), scan_id))


def manual_entry(store, identity_id, service, kind, url='', note='', source='manual'):
    if kind not in ('profile', 'account', 'newsletter', 'subscription', 'mention'):
        raise ValueError('Wybierz typ wpisu.')
    service = service.strip()
    url = clean_url(url)
    key = f'{kind}:{url or service.casefold()}'
    row_id, created = store.put(identity_id, source, kind, key, service, url)
    if note:
        row = next(r for r in store.findings() if r['id'] == row_id)
        store.review(row_id, row['status'], note)
    return row_id, created


def csv_safe(value):
    # Spreadsheet software can interpret CSV cells as formulas.
    text = str(value or '')
    return "'" + text if text.lstrip().startswith(('=', '+', '-', '@')) or text.startswith(('\t', '\r', '\n')) else text


def export_csv(store):
    output = io.StringIO(newline='')
    fields = ['service', 'identifier', 'kind', 'source', 'status', 'url', 'detail', 'first_seen', 'last_seen', 'note']
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    for row in store.findings():
        writer.writerow({f: csv_safe(row[f]) for f in fields})
    return output.getvalue()


class ProviderError(Exception):
    def __init__(self, message, stop=False):
        super().__init__(message)
        self.stop = stop


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request_json(url, headers, *, not_found_empty=False):
    req = Request(url, headers={'User-Agent': f'Subfinder/{VERSION}', 'Accept': 'application/json', **headers})
    opener = build_opener(NoRedirect())
    try:
        with opener.open(req, timeout=20) as response:
            raw = response.read(4_000_001)
            if len(raw) > 4_000_000:
                raise ProviderError('Odpowiedź przekracza limit rozmiaru.', stop=True)
            return json.loads(raw)
    except HTTPError as exc:
        if exc.code == 404 and not_found_empty:
            return []
        if exc.code == 429:
            raise ProviderError('Limit zapytań API. Wznów skan później.', stop=True) from None
        if exc.code in (401, 403, 402):
            raise ProviderError(f'API HTTP {exc.code}. Sprawdź klucz i plan.', stop=True) from None
        raise ProviderError(f'API HTTP {exc.code}.', stop=300 <= exc.code < 400) from None
    except (URLError, TimeoutError, ValueError, OSError):
        raise ProviderError('Nieprawidłowa odpowiedź lub brak połączenia z API.', stop=True) from None


def brave_pages(item, key, pages=2, langs=('en', 'de', 'pl'), get=request_json):
    phrase = f'"{item["value"]}"'
    for lang in langs:
        for offset in range(pages):
            query = urlencode({'q': phrase, 'country': 'ALL', 'search_lang': lang, 'count': 20,
                               'offset': offset, 'spellcheck': 'false', 'safesearch': 'moderate'})
            data = get('https://api.search.brave.com/res/v1/web/search?' + query, {'X-Subscription-Token': key})
            if not isinstance(data, dict):
                raise ProviderError('Nieprawidłowy format wyników Brave.', stop=True)
            yield data.get('web', {}).get('results', [])
            if not data.get('query', {}).get('more_results_available'):
                break


def brave_finding(item, result):
    try:
        url = clean_url(result.get('url', ''))
        if not url:
            return None
        service = urlsplit(url).hostname
        return {'identity_id': item['id'], 'identifier': item['value'], 'source': 'brave', 'kind': 'mention',
                'service': service, 'url': url, 'detail': str(result.get('title', ''))[:250],
                'evidence_key': url, 'status': 'review'}
    except (ValueError, AttributeError):
        return None


def hibp_findings(item, key, get=request_json):
    url = 'https://haveibeenpwned.com/api/v3/breachedaccount/' + quote(item['value'], safe='') + '?truncateResponse=false'
    data = get(url, {'hibp-api-key': key}, not_found_empty=True)
    if not isinstance(data, list):
        raise ProviderError('Nieprawidłowy format wyników Have I Been Pwned.', stop=True)
    for record in data:
        if not isinstance(record, dict) or not record.get('Name'):
            continue
        name = str(record['Name'])[:250]
        title = str(record.get('Title') or name)[:250]
        date = str(record.get('BreachDate', ''))[:30]
        domain = str(record.get('Domain', ''))[:250]
        tags = []
        if record.get('IsSpamList'):
            tags.append('lista spamowa')
        if not record.get('IsVerified'):
            tags.append('wyciek niezweryfikowany')
        yield {'identity_id': item['id'], 'source': 'hibp', 'kind': 'breach', 'evidence_key': name,
               'service': title, 'url': 'https://haveibeenpwned.com/',
               'detail': ' | '.join(filter(None, [date, domain, *tags]))}


def scan(store, providers, *, pages=2, store_brave=False, keys=None, get=request_json, progress=None, pause=time.sleep):
    """Return current Brave results in memory and persist supported evidence. No login probing."""
    keys = keys if keys is not None else {'brave': os.environ.get('BRAVE_API_KEY'), 'hibp': os.environ.get('HIBP_API_KEY')}
    if not providers or any(p not in ('brave', 'hibp') for p in providers):
        raise ValueError('Wybierz źródło wyszukiwania.')
    if not 1 <= pages <= 3:
        raise ValueError('Liczba stron musi wynosić od 1 do 3.')
    items = store.identities()
    if not items:
        raise ValueError('Dodaj co najmniej jeden identyfikator.')
    scan_id = store.start_scan(providers)
    errors, transient, seen = [], [], set()
    calls = added = 0

    def counted(url, headers, **kwargs):
        nonlocal calls
        calls += 1
        if progress:
            progress(calls, added)
        return get(url, headers, **kwargs)

    try:
        for provider in providers:
            if not keys.get(provider):
                errors.append(f'{provider}: brak klucza API.')
                continue
            for item in items:
                if provider == 'hibp' and item['kind'] != 'email':
                    continue
                try:
                    if provider == 'brave':
                        for results in brave_pages(item, keys[provider], pages, get=counted):
                            for result in results:
                                finding = brave_finding(item, result)
                                if not finding:
                                    continue
                                fingerprint = (item['id'], finding['evidence_key'])
                                if fingerprint in seen:
                                    continue
                                seen.add(fingerprint)
                                if store_brave:
                                    fields = {k: v for k, v in finding.items() if k != 'identifier'}
                                    added += store.put(**fields)[1]
                                else:
                                    transient.append(finding)
                            pause(0.25)
                    else:
                        for finding in hibp_findings(item, keys[provider], counted):
                            added += store.put(**finding)[1]
                        pause(7)  # Conservative for a low-tier HIBP plan.
                except ProviderError as exc:
                    errors.append(f'{provider} / identyfikator {item["id"]}: {exc}')
                    if exc.stop:
                        break
                if progress:
                    progress(calls, added)
    finally:
        store.finish_scan(scan_id, calls, added, errors)
    return {'scan_id': scan_id, 'requests': calls, 'added': added, 'errors': errors, 'live': transient}


def mail_date(raw):
    try:
        date = email.utils.parsedate_to_datetime(raw)
        if date.tzinfo is None:
            date = date.replace(tzinfo=timezone.utc)
        return date.astimezone(timezone.utc).isoformat(timespec='seconds')
    except (ValueError, TypeError, OverflowError, AttributeError):
        return now()


def import_mbox(store, path):
    """Import only newsletter metadata. No bodies, attachments or unsubscribe URLs are stored."""
    path = Path(path).expanduser()
    if path.is_dir():
        path = path / 'mbox'
    if not path.is_file():
        raise ValueError('Wskaż plik mbox lub pakiet .mbox z Apple Mail.')
    addresses = {i['value']: i['id'] for i in store.identities() if i['kind'] == 'email'}
    if not addresses:
        raise ValueError('Dodaj adresy e-mail przed importem.')
    box = mailbox.mbox(str(path), create=False)
    inspected = matched = added = 0
    try:
        for msg in box:
            inspected += 1
            list_id = str(msg.get('List-ID', '')).strip()
            if not (list_id or msg.get('List-Unsubscribe')):
                continue
            recipients = []
            for header in ('To', 'Delivered-To', 'X-Original-To', 'Envelope-To', 'Cc'):
                recipients.extend(msg.get_all(header, []))
            matches = {address.casefold() for _, address in email.utils.getaddresses(recipients)} & addresses.keys()
            if not matches:
                continue
            sender_name, sender = email.utils.parseaddr(str(msg.get('From', '')))
            if not sender and not list_id:
                continue
            service = sender_name or sender or list_id
            list_key = re.search(r'<([^>]+)>', list_id)
            key = (list_key.group(1) if list_key else list_id or sender).casefold()
            if not key:
                continue
            for recipient in matches:
                matched += 1
                _, created = store.put(addresses[recipient], 'mail', 'newsletter', key, service,
                                       detail='Nagłówki listy mailingowej', seen=mail_date(msg.get('Date')))
                added += created
    finally:
        box.close()
    return {'inspected': inspected, 'matched': matched, 'added': added}


def import_metadata(store, path):
    """Import a deliberately metadata-only CSV; reject unexpected/secret columns."""
    required = {'identifier', 'identifier_kind', 'service', 'kind'}
    allowed = required | {'url', 'note'}
    with open(path, newline='', encoding='utf-8-sig') as file:
        reader = csv.DictReader(file)
        fields = set(reader.fieldnames or [])
        if not required <= fields or not fields <= allowed:
            raise ValueError('CSV musi zawierać tylko identifier, identifier_kind, service, kind i opcjonalnie url, note. Nie eksportuj haseł.')
        rows = list(reader)
    # Validate all rows before writing.
    for row in rows:
        if None in row or not all(row.get(k) for k in required):
            raise ValueError('Niekompletny wiersz CSV.')
        identity(row['identifier'], row['identifier_kind'])
        clean_url(row.get('url', ''))
        if row['kind'] not in ('profile', 'account', 'newsletter', 'subscription', 'mention'):
            raise ValueError('Nieprawidłowy typ wpisu CSV.')
    added = 0
    for row in rows:
        item = store.add_identity(row['identifier_kind'], row['identifier'])
        _, created = manual_entry(store, item['id'], row['service'], row['kind'], row.get('url') or '', row.get('note') or '', source='metadata')
        added += created
    return {'rows': len(rows), 'added': added}
