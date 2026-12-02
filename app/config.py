"""Налаштування додатка; секрети не зберігаються в репозиторії."""
import os
import secrets
from pathlib import Path
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / '.env')


def env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).lower() in ('true', '1', 'yes')


ENVIRONMENT = os.getenv('ENVIRONMENT', 'development').lower()
PRODUCTION = ENVIRONMENT == 'production'
APP_BASE_URL = os.getenv('APP_BASE_URL', 'http://127.0.0.1:8000').rstrip('/')
DATABASE_URL = os.getenv('DATABASE_URL', 'sqlite:///./data/security.db')
COOKIE_SECURE = env_bool('COOKIE_SECURE', PRODUCTION)

APP_SECRET = os.getenv('APP_SECRET', '')
if not APP_SECRET:
    if PRODUCTION:
        raise RuntimeError('У production обов’язково задайте APP_SECRET в .env')
    secret_file = ROOT / 'data' / '.dev-secret'
    secret_file.parent.mkdir(parents=True, exist_ok=True)
    if not secret_file.exists():
        secret_file.write_text(secrets.token_urlsafe(48), encoding='utf-8')
        try:
            secret_file.chmod(0o600)
        except OSError:
            pass
    APP_SECRET = secret_file.read_text(encoding='utf-8').strip()

TURNSTILE_SITEKEY = os.getenv('TURNSTILE_SITEKEY', '1x00000000000000000000AA')
TURNSTILE_SECRET_KEY = os.getenv('TURNSTILE_SECRET_KEY', '1x0000000000000000000000000000000AA')
GOOGLE_CLIENT_ID = os.getenv('GOOGLE_CLIENT_ID', '')
GOOGLE_CLIENT_SECRET = os.getenv('GOOGLE_CLIENT_SECRET', '')
GOOGLE_ENABLED = bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET)

if PRODUCTION:
    if len(APP_SECRET) < 40:
        raise RuntimeError('APP_SECRET у production повинен бути довгим випадковим рядком')
    if not COOKIE_SECURE or not APP_BASE_URL.startswith('https://'):
        raise RuntimeError('Для production потрібні HTTPS та COOKIE_SECURE=true')
    if TURNSTILE_SITEKEY.startswith(('1x000', '2x000', '3x000')) or TURNSTILE_SECRET_KEY.startswith(('1x000', '2x000', '3x000')):
        raise RuntimeError('У production використовуйте реальні ключі Turnstile')
