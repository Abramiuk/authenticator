"""Повноцінні інтеграційні тести без зовнішніх SMTP, Turnstile, Google API."""
import re
import time
from urllib.parse import urlparse
import pytest
from sqlalchemy import select

from app.db import LoginEvent, User
from app.main import app
from app.security import (check_password, decrypt_secret, hash_password,
                          totp_at, validate_password, verify_totp)


@pytest.fixture(autouse=True)
def fake_captcha(monkeypatch):
    async def valid(response, ip):
        return response == 'test-captcha-passed'
    monkeypatch.setattr('app.main.validate_turnstile', valid)


@pytest.fixture(autouse=True)
def capture_real_email_requests(monkeypatch):
    """Імітуємо відправника в тестах, щоб не відправляти реальні листи."""
    messages = []
    def capture(recipient, subject, content):
        messages.append({'to': recipient, 'subject': subject, 'content': content})
    monkeypatch.setattr('app.main.send_mail', capture)
    monkeypatch.setattr('app.main.smtp_settings', lambda: {'host': 'mock-smtp.test'})
    app.state.test_emails = messages
    yield messages
    del app.state.test_emails


def csrf(client, page='/register'):
    r = client.get(page)
    assert r.status_code == 200, r.text[:300]
    m = re.search(r'name="csrf" value="([^"]+)"', r.text)
    assert m
    return m.group(1)


def register(client, email='user@example.test', password='StrongPass123!'):
    return client.post('/register', data={
        'csrf': csrf(client), 'full_name': 'Марія Тестова', 'email': email,
        'password': password, 'cf-turnstile-response': 'test-captcha-passed'}, follow_redirects=False)


def login(client, email='user@example.test', password='StrongPass123!'):
    return client.post('/login', data={'csrf': csrf(client, '/login'), 'email':email, 'password':password}, follow_redirects=False)


def last_link(factory, email='user@example.test'):
    messages = [m for m in app.state.test_emails if m['to'] == email]
    assert messages, f'Немає тестового відправлення для {email}'
    match = re.search(r'https?://\S+', messages[-1]['content'])
    assert match, messages[-1]['content']
    parsed = urlparse(match.group(0))
    return parsed.path + '?' + parsed.query


def activate(client, factory, email='user@example.test'):
    link = last_link(factory, email)
    r = client.get(link, follow_redirects=False)
    assert r.status_code == 303
    return link


def make_verified(setup, email='user@example.test'):
    client, factory = setup
    assert register(client, email=email).status_code == 303
    activate(client, factory, email)
    return client, factory


def test_weak_password_rejected(setup):
    client, factory = setup
    r = client.post('/register', data={'csrf':csrf(client), 'full_name':'Марія', 'email':'weak@example.test', 'password':'123', 'cf-turnstile-response':'test-captcha-passed'})
    assert r.status_code == 400
    assert 'щонайменше 8' in r.text
    with factory() as db:
        assert db.scalar(select(User).where(User.email == 'weak@example.test')) is None


def test_captcha_required(setup):
    client, _ = setup
    r = client.post('/register', data={'csrf':csrf(client), 'full_name':'Марія', 'email':'captcha@example.test', 'password':'StrongPass123!'})
    assert r.status_code == 400
    assert 'CAPTCHA не пройдено' in r.text


def test_csrf_blocks_cross_site(setup):
    client, _ = setup
    assert client.post('/register', data={'csrf':'wrong', 'full_name':'A', 'email':'test@example.test','password':'Aabc1234!', 'cf-turnstile-response':'test-captcha-passed'}).status_code == 403


def test_registration_activation_token_one_time(setup):
    client, factory = setup
    r = register(client)
    assert r.status_code == 303
    with factory() as db:
        user = db.scalar(select(User).where(User.email == 'user@example.test'))
        assert not user.is_verified
        assert user.password_hash != 'StrongPass123!'
        assert check_password(user.password_hash, 'StrongPass123!')
    link = activate(client, factory)
    assert client.get(link, follow_redirects=False).headers['location'].endswith('notice=expired')
    with factory() as db:
        assert db.scalar(select(User).where(User.email == 'user@example.test')).is_verified


def test_login_profile_logout(setup):
    client, factory = make_verified(setup)
    r = login(client)
    assert r.status_code == 303 and r.headers['location'].startswith('/profile')
    assert 'Марія Тестова' in client.get('/profile').text
    r = client.post('/logout', data={'csrf':csrf(client, '/profile')}, follow_redirects=False)
    assert r.status_code == 303
    assert client.get('/profile', follow_redirects=False).headers['location'] == '/login'


def test_brute_force_and_audit_log(setup):
    client, factory = make_verified(setup)
    for _ in range(5):
        assert login(client, password='WrongPass123!').status_code == 401
    assert login(client).status_code == 429
    with factory() as db:
        user = db.scalar(select(User).where(User.email == 'user@example.test'))
        assert user.locked_until is not None
        assert len(db.scalars(select(LoginEvent).where(LoginEvent.user_id == user.id)).all()) >= 6


def test_2fa_enrollment_and_login(setup):
    client, factory = make_verified(setup)
    login(client)
    assert client.post('/2fa/start', data={'csrf':csrf(client, '/2fa')}, follow_redirects=False).status_code == 303
    with factory() as db:
        user = db.scalar(select(User).where(User.email == 'user@example.test'))
        secret = decrypt_secret(user.totp_pending_encrypted)
    code = totp_at(secret, int(time.time()//30))
    r = client.post('/2fa/confirm', data={'csrf':csrf(client, '/2fa'), 'code':code}, follow_redirects=False)
    assert r.status_code == 303
    # Вихід, потім пароль => ще НЕ аутентифіковано, потрібен TOTP.
    client.post('/logout', data={'csrf':csrf(client, '/profile')})
    assert login(client).headers['location'] == '/login/2fa'
    assert client.get('/profile', follow_redirects=False).headers['location'] == '/login'
    assert client.post('/login/2fa', data={'csrf':csrf(client, '/login/2fa'), 'code':'000000'}).status_code == 401
    r = client.post('/login/2fa', data={'csrf':csrf(client, '/login/2fa'), 'code':code}, follow_redirects=False)
    assert r.status_code == 303
    assert client.get('/profile').status_code == 200
    # Захист від повторного використання TOTP
    assert verify_totp(secret, code, int(time.time()//30)) is None


def test_reset_password_and_one_time_link(setup):
    client, factory = make_verified(setup)
    login(client)
    assert client.get('/profile').status_code == 200
    r = client.post('/forgot-password', data={'csrf':csrf(client, '/forgot-password'), 'email':'user@example.test'}, follow_redirects=False)
    assert r.status_code == 303
    link = last_link(factory)
    token = link.split('token=')[1]
    assert client.get(link).status_code == 200
    r = client.post('/reset-password', data={'csrf':csrf(client,link), 'token':token, 'password':'NewPassword456!'}, follow_redirects=False)
    assert r.status_code == 303
    assert client.get('/profile', follow_redirects=False).headers['location'] == '/login'
    assert client.get(link, follow_redirects=False).headers['location'].endswith('notice=expired')
    assert login(client).status_code == 401
    assert login(client, password='NewPassword456!').status_code == 303


def test_admin_rbac_and_manual_block(setup):
    client, factory = make_verified(setup)
    login(client)
    assert client.get('/admin').status_code == 403
    from app.db import User
    with factory() as db:
        db.add(User(email='admin@example.test', full_name='Admin Lab', role='admin', is_verified=True,
                    password_hash=hash_password('AdminPassword99!')))
        db.commit()
    client.post('/logout', data={'csrf':csrf(client, '/profile')})
    assert login(client, 'admin@example.test', 'AdminPassword99!').status_code == 303
    panel = client.get('/admin')
    assert panel.status_code == 200
    assert 'user@example.test' in panel.text
    with factory() as db:
        user = db.scalar(select(User).where(User.email == 'user@example.test'))
        uid = user.id
    r = client.post(f'/admin/users/{uid}/block', data={'csrf':csrf(client, '/admin'), 'action':'block'}, follow_redirects=False)
    assert r.status_code == 303
    with factory() as db:
        assert db.get(User, uid).is_blocked
    r = client.post(f'/admin/users/{uid}/block', data={'csrf':csrf(client, '/admin'), 'action':'unblock'}, follow_redirects=False)
    assert r.status_code == 303
    with factory() as db:
        assert not db.get(User, uid).is_blocked


def test_password_policy_unit():
    assert validate_password('short')
    assert validate_password('alllowercase123!')
    assert validate_password('ALLUPPERCASE123!')
    assert validate_password('NoDigitsHere!')
    assert validate_password('NoSpecial123')
    assert validate_password('StrongPass123!') is None


def test_email_delivery_to_arbitrary_recipient_and_no_mailbox(setup):
    client, _ = setup
    recipient = 'someone.outside@outlook.com'
    assert register(client, email=recipient).status_code == 303
    assert app.state.test_emails[-1]['to'] == recipient
    assert 'активація' in app.state.test_emails[-1]['subject']
    assert client.get('/dev/mailbox').status_code == 404
    assert 'Локальна пошта' not in client.get('/').text


def test_registration_smtp_error_does_not_leave_orphan_account(setup, monkeypatch):
    from app.mailer import EmailDeliveryError
    client, factory = setup
    monkeypatch.setattr('app.main.smtp_settings', lambda: {'host': 'smtp.example.org'})
    def failure(*args):
        raise EmailDeliveryError('SMTP rejected')
    monkeypatch.setattr('app.main.send_mail', failure)
    reply = register(client, email='failed@example.com')
    assert reply.status_code == 503
    with factory() as db:
        assert db.scalar(select(User).where(User.email == 'failed@example.com')) is None


def test_registration_without_smtp_shows_clear_error(setup, monkeypatch):
    from app.mailer import EmailConfigurationError
    client, factory = setup
    def missing():
        raise EmailConfigurationError('no SMTP')
    monkeypatch.setattr('app.main.smtp_settings', missing)
    response = register(client, email='unknown@example.com')
    assert response.status_code == 503
    assert 'SMTP' in response.text
    with factory() as db:
        assert db.scalar(select(User).where(User.email == 'unknown@example.com')) is None


def test_reset_email_is_addressed_to_registered_user(setup):
    client, factory = make_verified(setup, email='other.person@icloud.com')
    r = client.post('/forgot-password', data={'csrf':csrf(client, '/forgot-password'),
                                              'email':'other.person@icloud.com'}, follow_redirects=False)
    assert r.status_code == 303
    assert app.state.test_emails[-1]['to'] == 'other.person@icloud.com'
    assert 'reset-password?token=' in app.state.test_emails[-1]['content']


def test_real_smtp_starttls_delivery(monkeypatch):
    from app import mailer
    sent = []
    class Server:
        def __init__(self, host, port, timeout):
            assert host == 'smtp.gmail.com' and port == 587 and timeout > 0
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def ehlo(self): sent.append('ehlo')
        def starttls(self, context): sent.append('starttls')
        def login(self, username, password):
            assert username == 'sender@gmail.com' and password == 'app-password'
            sent.append('login')
        def send_message(self, msg):
            assert msg['To'] == 'target@ukr.net'
            assert 'target@ukr.net' not in msg['From']
            assert 'https://example.com/activate' in msg.get_content()
            sent.append('sent')
    monkeypatch.setattr(mailer.smtplib, 'SMTP', Server)
    for key, val in {'SMTP_HOST':'smtp.gmail.com', 'SMTP_PORT':'587',
                     'SMTP_SECURITY':'starttls', 'SMTP_USERNAME':'sender@gmail.com',
                     'SMTP_PASSWORD':'app-password', 'SMTP_FROM':'sender@gmail.com'}.items():
        monkeypatch.setenv(key, val)
    mailer.send_mail('target@ukr.net', 'Підтвердіть пошту',
                     'https://example.com/activate')
    assert sent == ['ehlo','starttls','ehlo','login','sent']


def test_real_smtp_ssl_delivery(monkeypatch):
    from app import mailer
    sent = []
    class Server:
        def __init__(self, host, port, timeout, context):
            assert host == 'smtp.example.com' and port == 465
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def ehlo(self): pass
        def login(self, username, password): pass
        def send_message(self, msg): sent.append(msg['To'])
    monkeypatch.setattr(mailer.smtplib, 'SMTP_SSL', Server)
    for key, val in {'SMTP_HOST':'smtp.example.com', 'SMTP_PORT':'465',
                     'SMTP_SECURITY':'ssl', 'SMTP_USERNAME':'sender@example.com',
                     'SMTP_PASSWORD':'app-password', 'SMTP_FROM':'sender@example.com'}.items():
        monkeypatch.setenv(key, val)
    mailer.send_mail('test@example.net', 'Привіт', 'Тест')
    assert sent == ['test@example.net']


def test_totp_rfc6238_vector():
    # RFC 6238: TOTP-HMAC-SHA1, час = 59 секунд (6 молодших цифр від 94287082)
    assert totp_at('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 1) == '287082'


def test_google_oidc_signature_state_nonce_pkce(setup, monkeypatch):
    import base64
    import hashlib
    import jwt
    import httpx
    from urllib.parse import parse_qs, urlparse
    from cryptography.hazmat.primitives.asymmetric import rsa
    from app import config, oidc

    client, factory = setup
    monkeypatch.setattr(config, 'GOOGLE_ENABLED', True)
    monkeypatch.setattr(config, 'GOOGLE_CLIENT_ID', 'test-web-client-id')
    monkeypatch.setattr(config, 'GOOGLE_CLIENT_SECRET', 'test-client-secret')
    client.get('/login')
    r = client.get('/auth/google', follow_redirects=False)
    assert r.status_code == 302
    parts = parse_qs(urlparse(r.headers['location']).query)
    nonce, state = parts['nonce'][0], parts['state'][0]
    challenge = parts['code_challenge'][0]
    assert parts['code_challenge_method'] == ['S256']
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key().public_numbers()
    b64 = lambda n: base64.urlsafe_b64encode(n.to_bytes((n.bit_length()+7)//8,'big')).rstrip(b'=').decode()
    jwk = {'kid':'test-key', 'kty':'RSA', 'e':b64(pub.e), 'n':b64(pub.n)}
    now = int(time.time())
    id_token = jwt.encode({
        'iss':'https://accounts.google.com', 'sub':'google-user-sub',
        'aud':'test-web-client-id', 'email':'google@example.test',
        'email_verified':True, 'name':'Користувач Google',
        'nonce':nonce, 'iat':now, 'exp':now+600,
    }, key, algorithm='RS256', headers={'kid':'test-key'})

    def handler(request):
        if request.url.path == '/token':
            params = parse_qs(request.content.decode())
            verifier = params['code_verifier'][0]
            digest = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
            assert digest == challenge
            assert params['client_secret'] == ['test-client-secret']
            return httpx.Response(200, json={'id_token':id_token})
        if request.url.path.endswith('/certs'):
            return httpx.Response(200, json={'keys':[jwk]})
        return httpx.Response(404)

    real_client = httpx.AsyncClient
    monkeypatch.setattr(oidc.httpx, 'AsyncClient', lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs))
    reply = client.get(f'/auth/google/callback?code=valid-code&state={state}', follow_redirects=False)
    assert reply.status_code == 303
    assert reply.headers['location'].startswith('/profile')
    assert 'google@example.test' in client.get('/profile').text
    with factory() as db:
        u = db.scalar(select(User).where(User.email == 'google@example.test'))
        assert u and u.is_verified and u.google_sub == 'google-user-sub'
    # callback не можна повторно використати (state уже видалено)
    assert client.get(f'/auth/google/callback?code=valid-code&state={state}', follow_redirects=False).headers['location'].endswith('notice=oautherror')


def test_repeated_registration_does_not_disclose_account_and_does_not_send_again(setup):
    client, _ = setup
    assert register(client, email='duplicate@example.test').status_code == 303
    count_before = len(app.state.test_emails)
    repeated = register(client, email='duplicate@example.test')
    assert repeated.status_code == 303
    assert repeated.headers['location'] == '/login?notice=registered'
    assert len(app.state.test_emails) == count_before


def test_referer_header_does_not_expose_token_query(setup):
    client, _ = setup
    reply = client.get('/reset-password?token=not-a-valid-secret', follow_redirects=False)
    assert reply.headers['referrer-policy'] == 'no-referrer'


def test_smtp_plaintext_mode_is_rejected(monkeypatch):
    from app.mailer import EmailConfigurationError, smtp_settings
    monkeypatch.setenv('SMTP_HOST', 'smtp.example.test')
    monkeypatch.setenv('SMTP_FROM', 'sender@example.test')
    monkeypatch.setenv('SMTP_SECURITY', 'none')
    with pytest.raises(EmailConfigurationError, match='без TLS'):
        smtp_settings()
