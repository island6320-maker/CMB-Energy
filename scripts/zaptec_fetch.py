"""Read-only Zaptec API sync; encrypts output, never logs credentials or sessions."""
import base64, datetime as dt, hashlib, json, os, secrets, urllib.parse, urllib.request

def request(url, data=None, token=None):
    headers = {'User-Agent': 'CMB-Energy/0.1', 'Accept': 'application/json'}
    if data is not None: headers['Content-Type'] = 'application/x-www-form-urlencoded'
    if token: headers['Authorization'] = 'Bearer ' + token
    with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=headers), timeout=35) as r:
        return json.load(r)

username=os.environ['ZAPTEC_USERNAME']; password=os.environ['ZAPTEC_PASSWORD']; phrase=os.environ['CMB_DATA_PASSPHRASE']
if not all((username,password,phrase)): raise SystemExit('Missing secrets')
token=request('https://api.zaptec.com/oauth/token', urllib.parse.urlencode({'grant_type':'password','username':username,'password':password,'scope':'openid'}).encode())['access_token']
now=dt.datetime.now(dt.timezone.utc); start=now-dt.timedelta(days=90)
base='https://api.zaptec.com/api/sessions/archived'
params={'From':start.isoformat(),'To':now.isoformat(),'InstallationId':'d00be535-9b4c-4138-8015-53cf3624b148'}
# First test: no pagination assumptions; fail rather than silently omit additional pages.
result=request(base+'?'+urllib.parse.urlencode(params),token=token)
if not isinstance(result.get('sessions'),list): raise SystemExit('Unexpected Zaptec response format')
if any(k.lower() in ('hasmore','nextpage') and v for k,v in result.items()): raise SystemExit('Pagination detected; adapt script before production')
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
salt=secrets.token_bytes(16); nonce=secrets.token_bytes(12)
key=hashlib.pbkdf2_hmac('sha256',phrase.encode(),salt,600000,32)
cipher=AESGCM(key).encrypt(nonce,json.dumps({'fetchedAt':now.isoformat(),'sessions':result['sessions']}).encode(),None)
with open('zaptec-encrypted.json','w') as f: json.dump({k:base64.b64encode(v).decode() for k,v in {'salt':salt,'nonce':nonce,'ciphertext':cipher}.items()},f)
print('Encrypted Zaptec test artifact generated; no plaintext published.')
