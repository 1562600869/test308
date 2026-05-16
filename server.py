#!/usr/bin/env python3
import json
import time
import hmac
import hashlib
import base64
import sqlite3
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse
from datetime import datetime, timedelta
import os

SECRET_KEY = b'digital_asset_management_secret_key_2024'
DB_FILE = 'drm_system.db'

def get_db_connection():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS assets (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            url TEXT NOT NULL,
            type TEXT NOT NULL,
            access_level TEXT NOT NULL,
            description TEXT,
            created_at TEXT NOT NULL
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS authorizations (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            asset_id TEXT NOT NULL,
            max_visits INTEGER,
            remaining_visits INTEGER,
            device_bound INTEGER NOT NULL DEFAULT 0,
            device_fingerprint TEXT,
            expires_at TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (asset_id) REFERENCES assets (id)
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS revoked_tokens (
            token_id TEXT PRIMARY KEY,
            revoked_at TEXT NOT NULL
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS access_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time TEXT NOT NULL,
            user_id TEXT NOT NULL,
            asset_id TEXT NOT NULL,
            asset_name TEXT NOT NULL,
            token TEXT NOT NULL,
            ip TEXT NOT NULL,
            user_agent TEXT
        )
    ''')
    
    conn.commit()
    conn.close()

def generate_jwt(payload, secret):
    header = {'alg': 'HS256', 'typ': 'JWT'}
    header_json = json.dumps(header, separators=(',', ':'))
    payload_json = json.dumps(payload, separators=(',', ':'))
    
    header_b64 = base64.urlsafe_b64encode(header_json.encode()).rstrip(b'=')
    payload_b64 = base64.urlsafe_b64encode(payload_json.encode()).rstrip(b'=')
    
    signing_input = header_b64 + b'.' + payload_b64
    signature = hmac.new(secret, signing_input, hashlib.sha256).digest()
    signature_b64 = base64.urlsafe_b64encode(signature).rstrip(b'=')
    
    token = header_b64 + b'.' + payload_b64 + b'.' + signature_b64
    return token.decode('utf-8')

def verify_jwt(token, secret):
    try:
        token_bytes = token.encode('utf-8')
        parts = token_bytes.split(b'.')
        if len(parts) != 3:
            return None, 'Invalid token format'
        
        header_b64, payload_b64, signature_b64 = parts
        signing_input = header_b64 + b'.' + payload_b64
        
        expected_signature = hmac.new(secret, signing_input, hashlib.sha256).digest()
        expected_signature_b64 = base64.urlsafe_b64encode(expected_signature).rstrip(b'=')
        
        if not hmac.compare_digest(signature_b64, expected_signature_b64):
            return None, 'Invalid signature'
        
        padding = 4 - len(payload_b64) % 4
        if padding != 4:
            payload_b64 += b'=' * padding
        payload = json.loads(base64.urlsafe_b64decode(payload_b64).decode('utf-8'))
        return payload, None
    except Exception as e:
        return None, str(e)

def is_token_revoked(token):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT 1 FROM revoked_tokens WHERE token_id = ?', (token,))
    result = cursor.fetchone()
    conn.close()
    return result is not None

def revoke_token_in_db(token):
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            'INSERT OR IGNORE INTO revoked_tokens (token_id, revoked_at) VALUES (?, ?)',
            (token, datetime.now().isoformat())
        )
        conn.commit()
        return True
    except Exception as e:
        print(f"Error revoking token: {e}")
        return False
    finally:
        conn.close()

def decrement_visits_atomic(auth_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            'UPDATE authorizations SET remaining_visits = remaining_visits - 1 WHERE id = ? AND remaining_visits > 0',
            (auth_id,)
        )
        conn.commit()
        affected_rows = cursor.rowcount
        
        if affected_rows > 0:
            cursor.execute('SELECT remaining_visits FROM authorizations WHERE id = ?', (auth_id,))
            result = cursor.fetchone()
            return True, result['remaining_visits'] if result else 0
        else:
            return False, 0
    except Exception as e:
        print(f"Error decrementing visits: {e}")
        return False, 0
    finally:
        conn.close()

def get_device_fingerprint(handler):
    user_agent = handler.headers.get('User-Agent', '')
    client_ip = handler.client_address[0]
    fingerprint = hashlib.sha256(f"{user_agent}{client_ip}".encode('utf-8')).hexdigest()
    return fingerprint

class DRMHandler(BaseHTTPRequestHandler):
    def _set_headers(self, status=200, content_type='application/json'):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type, Authorization')
        self.end_headers()
    
    def _send_json(self, data, status=200):
        self._set_headers(status)
        self.wfile.write(json.dumps(data, ensure_ascii=False).encode('utf-8'))
    
    def _send_error(self, message, status=400):
        self._send_json({'error': message}, status)
    
    def _get_request_body(self):
        content_length = int(self.headers.get('Content-Length', 0))
        return self.rfile.read(content_length)
    
    def do_OPTIONS(self):
        self._set_headers()
    
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        
        if path == '/':
            self.serve_file('index.html', 'text/html')
        elif path == '/style.css':
            self.serve_file('style.css', 'text/css')
        elif path == '/app.js':
            self.serve_file('app.js', 'application/javascript')
        elif path == '/api/assets':
            self.list_assets()
        elif path == '/api/authorizations':
            self.list_authorizations()
        elif path == '/api/logs':
            self.list_logs()
        elif path == '/api/access/test':
            self.access_asset()
        else:
            self._send_error('Not found', 404)
    
    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        
        if path == '/api/assets':
            self.add_asset()
        elif path == '/api/authorize':
            self.authorize_user()
        elif path == '/api/token':
            self.issue_token()
        elif path == '/api/revoke':
            self.revoke_token()
        else:
            self._send_error('Not found', 404)
    
    def serve_file(self, filename, content_type):
        if os.path.exists(filename):
            with open(filename, 'rb') as f:
                self._set_headers(200, content_type)
                self.wfile.write(f.read())
        else:
            self._send_error('File not found', 404)
    
    def list_assets(self):
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM assets ORDER BY created_at DESC')
        assets = [dict(row) for row in cursor.fetchall()]
        conn.close()
        self._send_json({'assets': assets})
    
    def add_asset(self):
        try:
            body = json.loads(self._get_request_body())
            asset_id = hashlib.sha256(f"{body['name']}{time.time()}".encode()).hexdigest()[:12]
            asset = {
                'id': asset_id,
                'name': body['name'],
                'url': body['url'],
                'type': body['type'],
                'access_level': body['access_level'],
                'description': body.get('description', ''),
                'created_at': datetime.now().isoformat()
            }
            
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO assets (id, name, url, type, access_level, description, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (asset['id'], asset['name'], asset['url'], asset['type'], asset['access_level'], asset['description'], asset['created_at']))
            conn.commit()
            conn.close()
            
            self._send_json(asset, 201)
        except Exception as e:
            self._send_error(str(e))
    
    def list_authorizations(self):
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM authorizations ORDER BY created_at DESC')
        auths = [dict(row) for row in cursor.fetchall()]
        for auth in auths:
            auth['device_bound'] = bool(auth['device_bound'])
        conn.close()
        self._send_json({'authorizations': auths})
    
    def authorize_user(self):
        try:
            body = json.loads(self._get_request_body())
            auth_id = hashlib.sha256(f"{body['user_id']}{body['asset_id']}{time.time()}".encode()).hexdigest()[:12]
            
            expires_at = None
            if 'valid_days' in body and body['valid_days']:
                expires_at = (datetime.now() + timedelta(days=int(body['valid_days']))).isoformat()
            
            max_visits = body.get('max_visits')
            if max_visits is not None:
                max_visits = int(max_visits)
            
            authorization = {
                'id': auth_id,
                'user_id': body['user_id'],
                'asset_id': body['asset_id'],
                'max_visits': max_visits,
                'remaining_visits': max_visits,
                'device_bound': 1 if body.get('device_bound', False) else 0,
                'device_fingerprint': None,
                'expires_at': expires_at,
                'created_at': datetime.now().isoformat()
            }
            
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO authorizations (id, user_id, asset_id, max_visits, remaining_visits, device_bound, device_fingerprint, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (authorization['id'], authorization['user_id'], authorization['asset_id'], authorization['max_visits'], authorization['remaining_visits'], authorization['device_bound'], authorization['device_fingerprint'], authorization['expires_at'], authorization['created_at']))
            conn.commit()
            conn.close()
            
            authorization['device_bound'] = bool(authorization['device_bound'])
            self._send_json(authorization, 201)
        except Exception as e:
            self._send_error(str(e))
    
    def issue_token(self):
        try:
            body = json.loads(self._get_request_body())
            auth_id = body['auth_id']
            
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM authorizations WHERE id = ?', (auth_id,))
            auth = cursor.fetchone()
            conn.close()
            
            if not auth:
                self._send_error('Authorization not found', 404)
                return
            
            auth = dict(auth)
            
            if auth['expires_at'] and datetime.fromisoformat(auth['expires_at']) < datetime.now():
                self._send_error('Authorization expired', 403)
                return
            
            if auth['remaining_visits'] is not None and auth['remaining_visits'] <= 0:
                self._send_error('No remaining visits', 403)
                return
            
            device_fp = get_device_fingerprint(self)
            if auth['device_bound']:
                if auth['device_fingerprint'] is None:
                    conn = get_db_connection()
                    cursor = conn.cursor()
                    cursor.execute('UPDATE authorizations SET device_fingerprint = ? WHERE id = ?', (device_fp, auth_id))
                    conn.commit()
                    conn.close()
                elif auth['device_fingerprint'] != device_fp:
                    self._send_error('Device mismatch', 403)
                    return
            
            exp = int(time.time()) + 3600
            payload = {
                'sub': auth['user_id'],
                'asset_id': auth['asset_id'],
                'auth_id': auth_id,
                'exp': exp,
                'device_fp': device_fp
            }
            
            token = generate_jwt(payload, SECRET_KEY)
            self._send_json({'token': token, 'expires_at': datetime.fromtimestamp(exp).isoformat()})
        except Exception as e:
            self._send_error(str(e))
    
    def access_asset(self):
        try:
            auth_header = self.headers.get('Authorization', '')
            if not auth_header.startswith('Bearer '):
                self._send_error('Missing or invalid Authorization header', 401)
                return
            
            token = auth_header[7:]
            
            if is_token_revoked(token):
                self._send_error('Token has been revoked', 401)
                return
            
            payload, error = verify_jwt(token, SECRET_KEY)
            if error:
                self._send_error(error, 401)
                return
            
            if payload['exp'] < time.time():
                self._send_error('Token expired', 401)
                return
            
            device_fp = get_device_fingerprint(self)
            if payload['device_fp'] != device_fp:
                self._send_error('Device fingerprint mismatch', 403)
                return
            
            auth_id = payload['auth_id']
            
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM authorizations WHERE id = ?', (auth_id,))
            auth = cursor.fetchone()
            
            if not auth:
                conn.close()
                self._send_error('Authorization not found', 404)
                return
            
            auth = dict(auth)
            asset_id = payload['asset_id']
            
            cursor.execute('SELECT * FROM assets WHERE id = ?', (asset_id,))
            asset = cursor.fetchone()
            conn.close()
            
            if not asset:
                self._send_error('Asset not found', 404)
                return
            
            asset = dict(asset)
            
            if auth['remaining_visits'] is not None:
                success, remaining = decrement_visits_atomic(auth_id)
                if not success:
                    self._send_error('访问次数已用尽', 403)
                    return
                auth['remaining_visits'] = remaining
            
            log_entry = {
                'time': datetime.now().isoformat(),
                'user_id': payload['sub'],
                'asset_id': asset_id,
                'asset_name': asset['name'],
                'token': token[:20] + '...',
                'ip': self.client_address[0],
                'user_agent': self.headers.get('User-Agent', '')
            }
            
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO access_logs (time, user_id, asset_id, asset_name, token, ip, user_agent)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (log_entry['time'], log_entry['user_id'], log_entry['asset_id'], log_entry['asset_name'], log_entry['token'], log_entry['ip'], log_entry['user_agent']))
            conn.commit()
            conn.close()
            
            self._send_json({
                'success': True,
                'asset': asset,
                'remaining_visits': auth['remaining_visits']
            })
        except Exception as e:
            self._send_error(str(e))
    
    def revoke_token(self):
        try:
            body = json.loads(self._get_request_body())
            token = body['token']
            revoke_token_in_db(token)
            self._send_json({'success': True, 'message': 'Token revoked'})
        except Exception as e:
            self._send_error(str(e))
    
    def list_logs(self):
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM access_logs ORDER BY time DESC LIMIT 100')
        logs = [dict(row) for row in cursor.fetchall()]
        conn.close()
        self._send_json({'logs': logs})
    
    def log_message(self, format, *args):
        pass

def run(server_class=HTTPServer, handler_class=DRMHandler, port=8080):
    init_db()
    server_address = ('', port)
    httpd = server_class(server_address, handler_class)
    print(f"Starting DRM server on port {port}...")
    print(f"Visit http://localhost:{port} to access the system")
    httpd.serve_forever()

if __name__ == '__main__':
    run()
