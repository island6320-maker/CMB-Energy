"""CMB Energy: read archived Zaptec sessions from 2026-10-01 and encrypt for Pages.
No plaintext session data, passwords, or tokens are written to GitHub artifacts.
"""
import base64
import datetime as dt
import hashlib
import json
import os
import secrets
import urllib.parse
import urllib.request
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

INSTALLATION_ID = 'd00be535-9b4c-4138-8015-53cf3624b148'
START = dt.datetime(2026, 10, 1, tzinfo=dt.timezone.utc)
BASE_URL = 'https://api.zaptec.com'

def api_request(path, *, form=None, token=None):
    headers = {'User-Agent': 'CMB-Energy/0.2', 'Accept': 'application/json'}
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode('utf-8')
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
    if token:
        headers['Authorization'] = 'Bearer ' + token
    req = urllib.request.Request(BASE_URL + path, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=45) as response:
        return json.load(response)

def main():
    username = os.environ.get('ZAPTEC_USERNAME', '')
    password = os.environ.get('ZAPTEC_PASSWORD', '')
    passphrase = os.environ.get('CMB_DATA_PASSPHRASE', '')
    if not username or not password or len(passphrase) < 20:
        raise SystemExit('Missing or invalid GitHub Secrets')
    token = api_request('/oauth/token', form={
        'grant_type': 'password', 'username': username,
        'password': password, 'scope': 'openid'
    })['access_token']
    now = dt.datetime.now(dt.timezone.utc)
    params = {
        'From': START.isoformat(), 'To': now.isoformat(),
        'InstallationId': INSTALLATION_ID, 'PageSize': 200
    }
    sessions = []
    seen_cursors = set()
    for page_no in range(1, 101):
        result = api_request('/api/sessions/archived?' + urllib.parse.urlencode(params), token=token)
        page = result.get('sessions')
        if not isinstance(page, list):
            raise RuntimeError('Unexpected Zaptec sessions response')
        sessions.extend(page)
        if not result.get('hasMore', False):
            break
        cursor = result.get('cursor')
        if not cursor or cursor in seen_cursors:
            raise RuntimeError('Invalid Zaptec pagination cursor')
        seen_cursors.add(cursor)
        params['Cursor'] = cursor
    else:
        raise RuntimeError('Too many Zaptec pages; refusing partial history')

    # Preserve original API fields, including session IDs, dates and kWh.
    payload = json.dumps({
        'version': 1, 'fetchedAt': now.isoformat(),
        'from': START.isoformat(), 'sessions': sessions
    }, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = hashlib.pbkdf2_hmac('sha256', passphrase.encode('utf-8'), salt, 600000, dklen=32)
    ciphertext = AESGCM(key).encrypt(nonce, payload, None)
    encode = lambda b: base64.b64encode(b).decode('ascii')
    with open('zaptec-encrypted.json', 'w', encoding='utf-8') as f:
        json.dump({
            'version': 1, 'algorithm': 'AES-256-GCM',
            'kdf': 'PBKDF2-SHA256', 'iterations': 600000,
            'salt': encode(salt), 'nonce': encode(nonce),
            'ciphertext': encode(ciphertext)
        }, f)
    print('Zaptec history encrypted successfully; session contents not logged.')

if __name__ == '__main__':
    main()
