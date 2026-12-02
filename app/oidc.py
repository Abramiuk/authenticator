"""Google OIDC Authorization Code Flow: state, nonce, PKCE S256, RS256 JWKS."""
import base64
import hashlib
import json
import secrets
import time
from urllib.parse import urlencode

import httpx
import jwt
from jwt.algorithms import RSAAlgorithm
from fastapi.responses import RedirectResponse

from . import config

AUTH_ENDPOINT = 'https://accounts.google.com/o/oauth2/v2/auth'
TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token'
JWKS_ENDPOINT = 'https://www.googleapis.com/oauth2/v3/certs'


def start_google_oidc(request):
    if not config.GOOGLE_ENABLED:
        raise RuntimeError('Google OIDC не налаштований')
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode('ascii')).digest()).rstrip(b'=').decode('ascii')
    request.session['google_oidc'] = {'state': state, 'nonce': nonce, 'verifier': verifier,
                                      'issued': int(time.time())}
    args = {'client_id': config.GOOGLE_CLIENT_ID, 'redirect_uri': config.APP_BASE_URL + '/auth/google/callback',
            'response_type': 'code', 'scope': 'openid email profile', 'state': state, 'nonce': nonce,
            'code_challenge': challenge, 'code_challenge_method': 'S256', 'prompt': 'select_account'}
    return RedirectResponse(AUTH_ENDPOINT + '?' + urlencode(args), status_code=302)


async def finish_google_oidc(request):
    """Повертає перевірені твердження Google; не довіряємо неперевіреному JWT."""
    flow = request.session.pop('google_oidc', None)  # одноразовий локальний стан
    if not flow or time.time() - flow.get('issued', 0) > 600:
        raise ValueError('Google OAuth state прострочено або відсутній')
    state = request.query_params.get('state', '')
    code = request.query_params.get('code', '')
    if not code or not state or not secrets.compare_digest(state, flow['state']):
        raise ValueError('Неправильний OAuth state/code')

    async with httpx.AsyncClient(timeout=10) as client:
        token_res = await client.post(TOKEN_ENDPOINT, data={
            'code': code, 'client_id': config.GOOGLE_CLIENT_ID,
            'client_secret': config.GOOGLE_CLIENT_SECRET,
            'redirect_uri': config.APP_BASE_URL + '/auth/google/callback',
            'grant_type': 'authorization_code', 'code_verifier': flow['verifier']})
        token_res.raise_for_status()
        id_token = token_res.json().get('id_token')
        if not id_token or len(id_token) > 25000:
            raise ValueError('ID token відсутній')
        header = jwt.get_unverified_header(id_token)
        if header.get('alg') != 'RS256' or not header.get('kid'):
            raise ValueError('Непідтримуваний підпис Google токена')
        keys_res = await client.get(JWKS_ENDPOINT)
        keys_res.raise_for_status()
        jwks = keys_res.json().get('keys', [])
    jwk = next((key for key in jwks if key.get('kid') == header['kid'] and key.get('kty') == 'RSA'), None)
    if not jwk:
        raise ValueError('Немає відповідного ключа підпису')
    public_key = RSAAlgorithm.from_jwk(json.dumps(jwk))
    claims = jwt.decode(id_token, key=public_key, algorithms=['RS256'],
                        audience=config.GOOGLE_CLIENT_ID,
                        issuer=['https://accounts.google.com', 'accounts.google.com'],
                        options={'require': ['exp', 'iat', 'iss', 'aud', 'sub', 'nonce']}, leeway=30)
    if not secrets.compare_digest(str(claims.get('nonce','')), flow['nonce']):
        raise ValueError('Невірний OIDC nonce')
    if claims.get('email_verified') is not True:
        raise ValueError('Email Google не підтверджено')
    if not claims.get('email') or not claims.get('sub'):
        raise ValueError('Відсутні обов’язкові твердження')
    return claims
