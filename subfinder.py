#!/usr/bin/env python3
"""Subfinder: local web UI and CLI. Python 3.10+, no third-party packages."""
from __future__ import annotations

import argparse
import html
import json
import os
import secrets
import sqlite3
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from core import Store, default_dir, export_csv, import_mbox, import_metadata, manual_entry, scan

STATIC = Path(__file__).resolve().parent / 'static'


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, store):
        super().__init__(address, Handler)
        self.store = store
        self.token = secrets.token_urlsafe(32)
        self.host = f'127.0.0.1:{self.server_port}'
        self.origin = 'http://' + self.host
        self.lock = threading.Lock()
        self.job = {'running': False, 'requests': 0, 'added': 0, 'errors': [], 'live': []}

    def start_job(self, providers, pages, storage):
        with self.lock:
            if self.job['running']:
                raise ValueError('Skan już trwa.')
            if not self.store.identities():
                raise ValueError('Dodaj co najmniej jeden identyfikator.')
            self.job = {'running': True, 'requests': 0, 'added': 0, 'errors': [], 'live': []}

        def progress(requests, added):
            with self.lock:
                self.job.update(requests=requests, added=added)

        def work():
            try:
                report = scan(self.store, providers, pages=pages, store_brave=storage, progress=progress)
            except Exception:
                # Avoid logging potentially sensitive provider data or credentials.
                report = {'errors': ['Skan przerwany przez błąd aplikacji. Sprawdź konfigurację.']}
            with self.lock:
                self.job.update(report, running=False)

        threading.Thread(target=work, daemon=True).start()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def respond(self, status, content, mime='application/json; charset=utf-8', filename=None):
        if isinstance(content, (dict, list)):
            content = json.dumps(content, ensure_ascii=False).encode('utf-8')
        if isinstance(content, str):
            content = content.encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(content)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        if filename:
            self.send_header('Content-Disposition', f'attachment; filename="{filename}"')
        self.end_headers()
        try:
            self.wfile.write(content)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def authorized(self, api=False):
        if self.headers.get('Host') != self.server.host:
            self.respond(403, {'error': 'Niedozwolony host.'})
            return False
        origin = self.headers.get('Origin')
        if origin is not None and origin != self.server.origin:
            self.respond(403, {'error': 'Niedozwolone źródło żądania.'})
            return False
        if api and not secrets.compare_digest(self.headers.get('X-Subfinder-Token', ''), self.server.token):
            self.respond(403, {'error': 'Odśwież aplikację.'})
            return False
        return True

    def read_json(self):
        if self.headers.get_content_type() != 'application/json':
            raise ValueError('Wymagany format JSON.')
        length = int(self.headers.get('Content-Length', '0'))
        if not 0 < length <= 262144:
            raise ValueError('Nieprawidłowy rozmiar żądania.')
        value = json.loads(self.rfile.read(length))
        if not isinstance(value, dict):
            raise ValueError('Wymagany obiekt JSON.')
        return value

    def do_GET(self):
        path = urlsplit(self.path).path
        if not self.authorized(api=path.startswith('/api/')):
            return
        if path == '/':
            page = (STATIC / 'index.html').read_text(encoding='utf-8').replace('__TOKEN__', html.escape(self.server.token))
            self.respond(200, page, 'text/html; charset=utf-8')
        elif path in ('/styles.css', '/app.js'):
            self.respond(200, (STATIC / path[1:]).read_bytes(), 'text/css; charset=utf-8' if path.endswith('.css') else 'application/javascript; charset=utf-8')
        elif path == '/api/state':
            with self.server.lock:
                job = dict(self.server.job)
            self.respond(200, {'identifiers': self.server.store.identities(), 'findings': self.server.store.findings(),
                               'scans': self.server.store.scans(), 'job': job,
                               'keys': {'brave': bool(os.environ.get('BRAVE_API_KEY')), 'hibp': bool(os.environ.get('HIBP_API_KEY'))}})
        elif path == '/api/export':
            self.respond(200, '\ufeff' + export_csv(self.server.store), 'text/csv; charset=utf-8', 'subfinder.csv')
        else:
            self.respond(404, {'error': 'Nie znaleziono strony.'})

    def do_POST(self):
        if not self.authorized(api=True):
            return
        path = urlsplit(self.path).path
        store = self.server.store
        try:
            data = self.read_json()
            if path == '/api/identifiers':
                if data.get('own') is not True:
                    raise ValueError('Potwierdź, że to Twój identyfikator.')
                result = store.add_identity(data['kind'], data['value'])
            elif path == '/api/identifiers/delete':
                with self.server.lock:
                    if self.server.job['running']:
                        raise ValueError('Zaczekaj na zakończenie skanu.')
                    store.delete_identity(int(data['id']))
                    self.server.job['live'] = [r for r in self.server.job['live'] if r['identity_id'] != int(data['id'])]
                result = {'ok': True}
            elif path == '/api/manual':
                row_id, created = manual_entry(store, int(data['identity_id']), data['service'], data['kind'], data.get('url', ''), data.get('note', ''))
                result = {'id': row_id, 'created': created}
            elif path == '/api/review':
                store.review(int(data['id']), data['status'], data.get('note', ''))
                result = {'ok': True}
            elif path == '/api/findings/delete':
                store.delete_finding(int(data['id']))
                result = {'ok': True}
            elif path == '/api/scan':
                providers = data.get('providers', [])
                if not isinstance(providers, list) or not providers or any(p not in ('brave', 'hibp') for p in providers) or len(set(providers)) != len(providers):
                    raise ValueError('Wybierz prawidłowe źródła.')
                if data.get('consent') is not True:
                    raise ValueError('Potwierdź wysłanie własnych identyfikatorów do wybranych API.')
                pages = int(data.get('pages', 2))
                if not 1 <= pages <= 3:
                    raise ValueError('Wybierz od 1 do 3 stron.')
                for provider in providers:
                    if not os.environ.get(provider.upper() + '_API_KEY'):
                        raise ValueError(f'Brak klucza API dla {provider}.')
                self.server.start_job(providers, pages, data.get('storage_rights') is True)
                result = {'ok': True}
            elif path == '/api/clear-live':
                with self.server.lock:
                    if self.server.job['running']:
                        raise ValueError('Zaczekaj na zakończenie skanu.')
                    self.server.job['live'] = []
                result = {'ok': True}
            else:
                self.respond(404, {'error': 'Nieznana operacja.'})
                return
            self.respond(200, result)
        except (ValueError, KeyError, TypeError, sqlite3.IntegrityError) as exc:
            self.respond(400, {'error': str(exc) if isinstance(exc, ValueError) else 'Nieprawidłowe dane.'})
        except Exception:
            self.respond(500, {'error': 'Błąd lokalnej aplikacji.'})


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description='Subfinder — lokalny rejestr własnych kont.')
    parser.add_argument('--data-dir', default=None, help='Prywatny katalog danych (domyślnie ~/.subfinder).')
    sub = parser.add_subparsers(dest='command')
    serve = sub.add_parser('serve', help='Otwórz lokalny interfejs.')
    serve.add_argument('--port', type=int, default=8765)
    serve.add_argument('--no-browser', action='store_true')
    ident = sub.add_parser('add', help='Dodaj własny identyfikator.')
    ident.add_argument('kind', choices=['email', 'username'])
    ident.add_argument('value')
    ident.add_argument('--own', action='store_true', required=True)
    run = sub.add_parser('scan', help='Wykonaj skan bez interfejsu.')
    run.add_argument('--provider', choices=['brave', 'hibp'], action='append', required=True)
    run.add_argument('--pages', type=int, choices=[1, 2, 3], default=2)
    run.add_argument('--consent', action='store_true', required=True, help='Wyślij własne identyfikatory do wybranych API.')
    run.add_argument('--brave-storage-rights', action='store_true', help='Użyj tylko, jeśli Twój plan umożliwia przechowywanie wyników.')
    imp = sub.add_parser('import-mbox', help='Zaimportuj metadane newsletterów.')
    imp.add_argument('path')
    meta = sub.add_parser('import-csv', help='Zaimportuj rejestr bez haseł.')
    meta.add_argument('path')
    sub.add_parser('export', help='Wyeksportuj rejestr CSV na stdout.')
    args = parser.parse_args(argv)
    store = Store(args.data_dir)
    try:
        if args.command in (None, 'serve'):
            with LocalServer(('127.0.0.1', getattr(args, 'port', 8765)), store) as server:
                print(f'Subfinder: {server.origin}\nDane: {store.directory}\nZatrzymaj: Ctrl+C', flush=True)
                if not getattr(args, 'no_browser', False):
                    webbrowser.open(server.origin)
                try:
                    server.serve_forever()
                except KeyboardInterrupt:
                    pass
        elif args.command == 'add':
            store.add_identity(args.kind, args.value)
            print('Dodano identyfikator.')
        elif args.command == 'scan':
            providers = list(dict.fromkeys(args.provider))
            if 'brave' in providers and not args.brave_storage_rights:
                raise ValueError('Skan Brave bez prawa zapisu wykonaj w interfejsie przeglądarkowym. CLI nie zachowuje wyników tymczasowych.')
            report = scan(store, providers, pages=args.pages, store_brave=args.brave_storage_rights)
            print(json.dumps({k: v for k, v in report.items() if k != 'live'}, ensure_ascii=False, indent=2))
            return int(bool(report['errors']))
        elif args.command == 'import-mbox':
            print(json.dumps(import_mbox(store, args.path), ensure_ascii=False))
        elif args.command == 'import-csv':
            print(json.dumps(import_metadata(store, args.path), ensure_ascii=False))
        elif args.command == 'export':
            sys.stdout.write(export_csv(store))
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(f'Błąd: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
