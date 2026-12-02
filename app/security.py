"""Паролі Argon2id, шифрування TOTP, токени, CSRF та CAPTCHA."""
import base64
import hashlib
import hmac
import io
import re
import secrets
import time
from datetime import timedelta
from urllib.parse import quote, urlencode
import struct

import httpx
import qrcode
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet

from . import config
from .db import OneTimeToken, utcnow

_hasher = PasswordHasher(time_cost=2, memory_cost=32768, parallelism=2)
_key = base64.urlsafe_b64encode(hashlib.sha256(config.APP_SECRET.encode()).digest())
_fernet = Fernet(_key)


def validate_password(password: str) -> str | None:
    if len(password) < 8:
        return 'Пароль має містити щонайменше 8 символів.'
    if len(password) > 128:
        return 'Пароль повинен мати не більше 128 символів.'
    if not any(c.isupper() for c in password) or not any(c.islower() for c in password):
        return 'Додайте принаймні одну велику і одну малу літеру.'
    if not any(c.isdigit() for c in password):
        return 'Пароль повинен містити цифру.'
    if not any(not c.isalnum() for c in password):
        return 'Пароль повинен містити спеціальний символ.'
    if password.casefold() in {'password1!', 'qwerty123!', 'admin123!', '12345678a!'}:
        return 'Цей пароль надто поширений. Оберіть інший.'
    return None


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def check_password(hashed: str | None, password: str) -> bool:
    if not hashed:
        return False
    try:
        return _hasher.verify(hashed, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def generate_token(db, user_id: int, purpose: str, minutes: int):
    from sqlalchemy import select
    pending = db.scalars(select(OneTimeToken).where(
        OneTimeToken.user_id == user_id,
        OneTimeToken.purpose == purpose,
        OneTimeToken.used_at.is_(None),
    )).all()
    for row in pending:
        row.used_at = utcnow()
    raw = secrets.token_urlsafe(32)
    db.add(OneTimeToken(user_id=user_id, purpose=purpose,
                        token_hash=hash_token(raw), expires_at=utcnow()+timedelta(minutes=minutes)))
    db.flush()
    return raw


def lookup_token(db, raw: str, purpose: str):
    from sqlalchemy import select
    if len(raw) > 200 or len(raw) < 25:
        return None
    return db.scalar(select(OneTimeToken).where(
        OneTimeToken.token_hash == hash_token(raw),
        OneTimeToken.purpose == purpose,
        OneTimeToken.used_at.is_(None),
        OneTimeToken.expires_at > utcnow(),
    ))


def encrypt_secret(secret: str) -> str:
    return _fernet.encrypt(secret.encode()).decode()


def decrypt_secret(ciphertext: str) -> str:
    return _fernet.decrypt(ciphertext.encode()).decode()


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode('ascii').rstrip('=')


def totp_at(secret: str, time_step: int) -> str:
    """RFC 6238/4226: стандартний TOTP (HMAC-SHA1, 6 цифр, 30 секунд)."""
    key = base64.b32decode(secret + '=' * ((8 - len(secret) % 8) % 8), casefold=True)
    digest = hmac.new(key, struct.pack('>Q', time_step), hashlib.sha1).digest()
    offset = digest[-1] & 15
    number = (int.from_bytes(digest[offset:offset+4], 'big') & 0x7fffffff) % 1000000
    return f'{number:06d}'


def verify_totp(secret: str, code: str, last_step: int | None = None):
    """Повертає часовий крок або None; відхиляє повторно використані OTP."""
    if not re.fullmatch(r'\d{6}', code.strip()):
        return None
    current = int(time.time() // 30)
    for step in (current, current - 1, current + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(totp_at(secret, step), code.strip()):
            return step
    return None


def qr_data_uri(secret: str, email: str) -> str:
    uri = 'otpauth://totp/' + quote('SecureAccounts Lab 6:' + email, safe='') + '?' + urlencode({'secret': secret, 'issuer':'SecureAccounts Lab 6', 'algorithm':'SHA1', 'digits':6, 'period':30})
    img = qrcode.make(uri)
    buffer = io.BytesIO()
    img.save(buffer, format='PNG')
    return 'data:image/png;base64,' + base64.b64encode(buffer.getvalue()).decode('ascii')


async def validate_turnstile(response: str, ip_address: str) -> bool:
    """Верифікація здійснюється тільки на сервері; при збої мережі відмова."""
    if not response or not config.TURNSTILE_SECRET_KEY:
        return False
    try:
        async with httpx.AsyncClient(timeout=8) as client:
            reply = await client.post('https://challenges.cloudflare.com/turnstile/v0/siteverify',
                                      data={'secret': config.TURNSTILE_SECRET_KEY,
                                            'response': response,
                                            'remoteip': ip_address})
        reply.raise_for_status()
        payload = reply.json()
        if not payload.get('success', False):
            return False
        # Демо ключі повертають example.com. У production перевіряємо hostname.
        if config.PRODUCTION:
            from urllib.parse import urlsplit
            return payload.get('hostname') == urlsplit(config.APP_BASE_URL).hostname
        return True
    except (httpx.HTTPError, ValueError):
        return False
