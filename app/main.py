"""SecureAccounts Lab 6: повний вебзастосунок для демонстрації семи завдань."""
import secrets
import logging
from datetime import timedelta
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from . import config
from .db import (Base, LoginEvent, OneTimeToken, SessionLocal,
                 User, WebSession, engine, get_db, utcnow)
from .mailer import EmailConfigurationError, EmailDeliveryError, send_mail, smtp_settings
from .oidc import finish_google_oidc, start_google_oidc
from .security import (check_password, decrypt_secret, encrypt_secret, generate_token,
                       hash_password, hash_token, lookup_token, qr_data_uri,
                       validate_password, validate_turnstile, verify_totp, generate_totp_secret)

ROOT = Path(__file__).resolve().parent
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(title='SecureAccounts — Lab 6', docs_url=None, redoc_url=None, lifespan=lifespan)
# Це окрема підписана cookie ЛИШЕ для state/nonce Google OIDC, а не для авторизації.
app.add_middleware(SessionMiddleware, secret_key=config.APP_SECRET, session_cookie='oidc_flow',
                   same_site='lax', https_only=config.COOKIE_SECURE, max_age=600)
app.mount('/static', StaticFiles(directory=ROOT / 'static'), name='static')
templates = Jinja2Templates(directory=ROOT / 'templates')



@app.middleware('http')
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    # URL можуть містити токени активації та відновлення. Не розголошуємо їх через Referer.
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    response.headers['Cache-Control'] = 'no-store'
    if config.PRODUCTION:
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response


MESSAGES = {
    'registered': 'Акаунт створено! Активуйте його за посиланням із листа.',
    'activated': 'Вашу електронну пошту підтверджено. Можете користуватися всіма функціями.',
    'expired': 'Посилання вже використане або термін його дії минув.',
    'sent': 'Якщо адреса знайдена, лист із подальшими інструкціями надіслано.',
    'reset': 'Пароль оновлено. Увійдіть із новим паролем.',
    'logout': 'Ви вийшли із системи.',
    'login': 'Вхід успішний.',
    'verify': 'Спочатку підтвердьте адресу електронної пошти.',
    'twofa': 'Двофакторну автентифікацію увімкнено.',
    'twofaoff': 'Двофакторну автентифікацію вимкнено.',
    'unlocked': 'Обліковий запис розблоковано.',
    'blocked': 'Обліковий запис заблоковано.',
    'updated': 'Дані збережено.',
    'oautherror': 'Не вдалося виконати вхід Google. Перевірте налаштування або спробуйте ще раз.',
    'googleconflict': 'Акаунт із таким email існує, але не активований або пов’язаний з іншим Google-акаунтом.',
}


def redirect(to: str):
    return RedirectResponse(url=to, status_code=303)


def ip_of(request: Request):
    # Не довіряємо неперевіреним X-Forwarded-For.
    return request.client.host if request.client else 'unknown'


def read_session(request: Request, db: Session):
    raw = request.cookies.get('sa_session')
    if not raw or len(raw) > 200:
        return None
    return db.scalar(select(WebSession).where(
        WebSession.token_hash == hash_token(raw), WebSession.expires_at > utcnow()))


def create_session(db: Session, user_id=None, pending_user_id=None):
    raw = secrets.token_urlsafe(36)
    duration = timedelta(minutes=10) if pending_user_id else timedelta(days=7)
    sess = WebSession(token_hash=hash_token(raw), csrf=secrets.token_urlsafe(32),
                      user_id=user_id, pending_user_id=pending_user_id,
                      expires_at=utcnow() + duration)
    db.add(sess)
    db.commit()
    return sess, raw


def cookie(response, raw):
    response.set_cookie('sa_session', raw, httponly=True, secure=config.COOKIE_SECURE,
                        samesite='lax', max_age=7*24*3600, path='/')
    return response


def rotate_auth(request: Request, db: Session, user_id=None, pending_user_id=None, to='/profile'):
    old = read_session(request, db)
    if old:
        db.delete(old)
        db.commit()
    sess, raw = create_session(db, user_id=user_id, pending_user_id=pending_user_id)
    return cookie(redirect(to), raw)


def current_user(request: Request, db: Session):
    sess = read_session(request, db)
    if not sess or not sess.user_id:
        return None
    user = db.get(User, sess.user_id)
    return user if user and not user.is_blocked else None


def view(request: Request, db: Session, template: str, status_code=200, **data):
    sess = read_session(request, db)
    new_raw = None
    if sess is None:
        sess, new_raw = create_session(db)
    user = current_user(request, db)
    code = request.query_params.get('notice', '')
    ctx = {'request': request, 'user': user, 'csrf': sess.csrf, 'message': MESSAGES.get(code),
           'google_enabled': config.GOOGLE_ENABLED, 'turnstile_sitekey': config.TURNSTILE_SITEKEY,
           'now': utcnow,
           **data}
    response = templates.TemplateResponse(request=request, name=template,
                                          context=ctx, status_code=status_code)
    if new_raw:
        cookie(response, new_raw)
    return response


def form_session(request: Request, db: Session, csrf: str):
    sess = read_session(request, db)
    if not sess or not secrets.compare_digest(csrf, sess.csrf):
        raise HTTPException(403, 'Невірний CSRF-токен. Оновіть сторінку.')
    return sess


def require_user(request: Request, db: Session, verified=True):
    user = current_user(request, db)
    if not user:
        return None, redirect('/login')
    if verified and not user.is_verified:
        return None, redirect('/profile?notice=verify')
    return user, None


def require_admin(request: Request, db: Session):
    user, problem = require_user(request, db)
    if problem:
        return None, problem
    if user.role != 'admin':
        raise HTTPException(403, 'Доступ дозволено лише адміністратору.')
    return user, None


def log_login(db: Session, request: Request, email: str, success: bool, result: str, user=None):
    db.add(LoginEvent(user_id=user.id if user else None, email=email,
                      ip_address=ip_of(request), user_agent=request.headers.get('user-agent','')[:250],
                      succeeded=success, result=result))
    db.commit()


def send_activation(db: Session, user: User):
    token = generate_token(db, user.id, 'activation', minutes=24*60)
    link = f'{config.APP_BASE_URL}/activate?token={quote(token)}'
    send_mail(user.email, 'SecureAccounts: активація акаунта',
              f'Вітаємо, {user.full_name}!\n\nДля активації відкрийте посилання:\n{link}\n\n'
              'Посилання одноразове та дійсне 24 години. Якщо ви не реєструвалися, ігноруйте лист.')


@app.get('/')
def homepage(request: Request, db: Session = Depends(get_db)):
    return view(request, db, 'home.html')


@app.get('/register')
def registration_page(request: Request, db: Session = Depends(get_db)):
    return view(request, db, 'register.html')


@app.post('/register')
async def registration(request: Request, csrf: str = Form(...), full_name: str = Form(...),
                       email: str = Form(...), password: str = Form(...),
                       captcha: str = Form('', alias='cf-turnstile-response'),
                       db: Session = Depends(get_db)):
    form_session(request, db, csrf)
    email = email.strip().lower()
    full_name = full_name.strip()
    if not (1 <= len(full_name) <= 150) or not (3 <= len(email) <= 254) or '@' not in email:
        return view(request, db, 'register.html', status_code=400, error='Перевірте ім’я та email.', email=email, full_name=full_name)
    problem = validate_password(password)
    if problem:
        return view(request, db, 'register.html', status_code=400, error=problem, email=email, full_name=full_name)
    if not await validate_turnstile(captcha, ip_of(request)):
        return view(request, db, 'register.html', status_code=400, error='CAPTCHA не пройдено. Спробуйте ще раз.', email=email, full_name=full_name)
    try:
        # Поки SMTP не налаштовано, обліковий запис не створюємо.
        smtp_settings()
    except EmailConfigurationError:
        return view(request, db, 'register.html', status_code=503,
                    error='Надсилання листів ще не налаштоване. Адміністратор має вказати SMTP у файлі .env.',
                    email=email, full_name=full_name)
    # Не повідомляємо анонімному відвідувачу, чи існує такий email у базі.
    if db.scalar(select(User.id).where(User.email == email)):
        return redirect('/login?notice=registered')
    try:
        user = User(email=email, full_name=full_name, password_hash=hash_password(password), role='user')
        db.add(user)
        db.flush()
        send_activation(db, user)
        db.commit()
    except (EmailConfigurationError, EmailDeliveryError):
        db.rollback()
        return view(request, db, 'register.html', status_code=503,
                    error='Не вдалося надіслати лист на вказану пошту. Перевірте SMTP-налаштування та повторіть реєстрацію.',
                    email=email, full_name=full_name)
    return redirect('/login?notice=registered')


@app.get('/activate')
def activate(request: Request, token: str = '', db: Session = Depends(get_db)):
    row = lookup_token(db, token, 'activation')
    if not row:
        return redirect('/login?notice=expired')
    user = db.get(User, row.user_id)
    if not user:
        return redirect('/login?notice=expired')
    row.used_at = utcnow()
    user.is_verified = True
    db.commit()
    return redirect('/login?notice=activated')


@app.get('/login')
def login_page(request: Request, db: Session = Depends(get_db)):
    return view(request, db, 'login.html')


@app.post('/login')
def login(request: Request, csrf: str = Form(...), email: str = Form(...),
              password: str = Form(...), db: Session = Depends(get_db)):
    form_session(request, db, csrf)
    email = email.strip().lower()
    user = db.scalar(select(User).where(User.email == email))
    recent = utcnow() - timedelta(minutes=15)
    too_many_ip = db.scalar(select(func.count()).select_from(LoginEvent).where(
        LoginEvent.ip_address == ip_of(request), LoginEvent.succeeded.is_(False),
        LoginEvent.created_at > recent)) >= 20
    if too_many_ip:
        log_login(db, request, email, False, 'ip_rate_limited', user)
        return view(request, db, 'login.html', status_code=429, error='Забагато спроб входу з цієї адреси. Повторіть через 15 хвилин.', email=email)
    if user and user.is_blocked:
        log_login(db, request, email, False, 'blocked_by_admin', user)
        return view(request, db, 'login.html', status_code=403, error='Акаунт заблокований адміністратором.', email=email)
    if user and user.locked_until:
        if user.locked_until > utcnow():
            log_login(db, request, email, False, 'temporary_lock', user)
            return view(request, db, 'login.html', status_code=429, error='Акаунт тимчасово заблоковано через невдалі спроби входу.', email=email)
        user.failed_login_count = 0
        user.locked_until = None
        db.commit()
    if not user or not check_password(user.password_hash, password):
        if user:
            user.failed_login_count += 1
            if user.failed_login_count >= 5:
                user.locked_until = utcnow() + timedelta(minutes=15)
            db.commit()
        log_login(db, request, email, False, 'wrong_password', user)
        return view(request, db, 'login.html', status_code=401,
                    error='Невірний email або пароль.' if not (user and user.locked_until) else 'Перевищено 5 спроб: акаунт заблоковано на 15 хвилин.', email=email)
    user.failed_login_count = 0
    user.locked_until = None
    db.commit()
    if user.totp_enabled:
        log_login(db, request, email, False, '2fa_required', user)
        return rotate_auth(request, db, pending_user_id=user.id, to='/login/2fa')
    log_login(db, request, email, True, 'password_login', user)
    return rotate_auth(request, db, user_id=user.id, to='/profile?notice=login')


@app.get('/login/2fa')
def twofa_login_page(request: Request, db: Session = Depends(get_db)):
    sess = read_session(request, db)
    if not sess or not sess.pending_user_id:
        return redirect('/login')
    return view(request, db, '2fa_login.html')


@app.post('/login/2fa')
def twofa_login(request: Request, csrf: str = Form(...), code: str = Form(...),
                db: Session = Depends(get_db)):
    sess = form_session(request, db, csrf)
    if not sess.pending_user_id:
        return redirect('/login')
    user = db.get(User, sess.pending_user_id)
    if not user or not user.totp_enabled or not user.totp_encrypted or user.is_blocked or (user.locked_until and user.locked_until > utcnow()):
        return redirect('/login')
    failures = db.scalar(select(func.count()).select_from(LoginEvent).where(
        LoginEvent.user_id == user.id, LoginEvent.result == '2fa_failed',
        LoginEvent.created_at > utcnow() - timedelta(minutes=10)))
    if failures >= 5:
        return view(request, db, '2fa_login.html', error='Перевищено кількість спроб. Почніть вхід знову.', status_code=429)
    step = verify_totp(decrypt_secret(user.totp_encrypted), code, user.last_totp_step)
    if step is None:
        log_login(db, request, user.email, False, '2fa_failed', user)
        return view(request, db, '2fa_login.html', error='Невірний або вже використаний код.', status_code=401)
    user.last_totp_step = step
    db.commit()
    log_login(db, request, user.email, True, '2fa_login', user)
    return rotate_auth(request, db, user_id=user.id, to='/profile?notice=login')


@app.post('/logout')
def logout(request: Request, csrf: str = Form(...), db: Session = Depends(get_db)):
    sess = form_session(request, db, csrf)
    db.delete(sess)
    db.commit()
    resp = redirect('/login?notice=logout')
    resp.delete_cookie('sa_session', path='/')
    return resp


@app.get('/profile')
def profile(request: Request, db: Session = Depends(get_db)):
    user, problem = require_user(request, db, verified=False)
    if problem:
        return problem
    return view(request, db, 'profile.html')


@app.post('/profile/name')
def change_name(request: Request, csrf: str = Form(...), full_name: str = Form(...),
                db: Session = Depends(get_db)):
    form_session(request, db, csrf)
    user, problem = require_user(request, db)
    if problem:
        return problem
    name = full_name.strip()
    if not 1 <= len(name) <= 150:
        return view(request, db, 'profile.html', error='Ім’я має містити від 1 до 150 символів.', status_code=400)
    user.full_name = name
    db.commit()
    return redirect('/profile?notice=updated')


@app.post('/activation/resend')
def resend_activation(request: Request, csrf: str = Form(...), db: Session = Depends(get_db)):
    form_session(request, db, csrf)
    user, problem = require_user(request, db, verified=False)
    if problem:
        return problem
    if user.is_verified:
        return redirect('/profile')
    latest = db.scalar(select(OneTimeToken).where(
        OneTimeToken.user_id == user.id, OneTimeToken.purpose == 'activation').order_by(OneTimeToken.created_at.desc()))
    if latest and latest.created_at > utcnow() - timedelta(seconds=60):
        return view(request, db, 'profile.html', error='Повторне надсилання доступне через 60 секунд.', status_code=429)
    try:
        send_activation(db, user)
        db.commit()
    except (EmailConfigurationError, EmailDeliveryError):
        db.rollback()
        return view(request, db, 'profile.html', error='Не вдалося відправити лист. Перевірте налаштування SMTP.', status_code=503)
    return redirect('/profile?notice=sent')


@app.get('/2fa')
def twofa_page(request: Request, db: Session = Depends(get_db)):
    user, problem = require_user(request, db)
    if problem:
        return problem
    qr = None
    secret = None
    if not user.totp_enabled and user.totp_pending_encrypted:
        secret = decrypt_secret(user.totp_pending_encrypted)
        qr = qr_data_uri(secret, user.email)
    return view(request, db, 'twofa_settings.html', qr=qr, secret=secret)


@app.post('/2fa/start')
def twofa_start(request: Request, csrf: str = Form(...), db: Session = Depends(get_db)):
    form_session(request, db, csrf)
    user, problem = require_user(request, db)
    if problem:
        return problem
    if not user.totp_enabled:
        user.totp_pending_encrypted = encrypt_secret(generate_totp_secret())
        db.commit()
    return redirect('/2fa')


@app.post('/2fa/confirm')
def twofa_confirm(request: Request, csrf: str = Form(...), code: str = Form(...),
                   db: Session = Depends(get_db)):
    form_session(request, db, csrf)
    user, problem = require_user(request, db)
    if problem:
        return problem
    if not user.totp_pending_encrypted or user.totp_enabled:
        return redirect('/2fa')
    secret = decrypt_secret(user.totp_pending_encrypted)
    if verify_totp(secret, code) is None:
        return view(request, db, 'twofa_settings.html', qr=qr_data_uri(secret, user.email),
                    secret=secret, error='Невірний код. Перевірте час на телефоні.', status_code=400)
    user.totp_enabled = True
    user.totp_encrypted = user.totp_pending_encrypted
    user.totp_pending_encrypted = None
    user.last_totp_step = None
    db.commit()
    return redirect('/profile?notice=twofa')


@app.post('/2fa/disable')
def twofa_disable(request: Request, csrf: str = Form(...), code: str = Form(...),
                   db: Session = Depends(get_db)):
    form_session(request, db, csrf)
    user, problem = require_user(request, db)
    if problem:
        return problem
    if not user.totp_enabled or not user.totp_encrypted:
        return redirect('/2fa')
    step = verify_totp(decrypt_secret(user.totp_encrypted), code, user.last_totp_step)
    if step is None:
        return view(request, db, 'twofa_settings.html', error='Невірний або використаний код.', status_code=400)
    user.totp_enabled = False
    user.totp_encrypted = None
    user.totp_pending_encrypted = None
    user.last_totp_step = None
    db.commit()
    return redirect('/profile?notice=twofaoff')


@app.get('/forgot-password')
def forgot_page(request: Request, db: Session = Depends(get_db)):
    return view(request, db, 'forgot.html')


@app.post('/forgot-password')
def forgot_request(request: Request, csrf: str = Form(...), email: str = Form(...),
                   db: Session = Depends(get_db)):
    form_session(request, db, csrf)
    email = email.strip().lower()
    user = db.scalar(select(User).where(User.email == email))
    # Завжди однакове повідомлення, щоб не розкривати наявність користувача.
    if user and not user.is_blocked:
        latest = db.scalar(select(OneTimeToken).where(
            OneTimeToken.user_id == user.id, OneTimeToken.purpose == 'reset').order_by(OneTimeToken.created_at.desc()))
        if not latest or latest.created_at < utcnow() - timedelta(seconds=60):
            token = generate_token(db, user.id, 'reset', minutes=30)
            link = f'{config.APP_BASE_URL}/reset-password?token={quote(token)}'
            try:
                send_mail(user.email, 'SecureAccounts: відновлення пароля',
                          f'Для встановлення нового пароля відкрийте:\n{link}\n\n'
                          'Посилання одноразове, дійсне 30 хвилин. Якщо не ви запитували — ігноруйте лист.')
                db.commit()
            except (EmailConfigurationError, EmailDeliveryError):
                db.rollback()
                logger.warning('Could not send password reset email')
    return redirect('/login?notice=sent')


@app.get('/reset-password')
def reset_page(request: Request, token: str = '', db: Session = Depends(get_db)):
    if not lookup_token(db, token, 'reset'):
        return redirect('/login?notice=expired')
    return view(request, db, 'reset.html', token=token)


@app.post('/reset-password')
def reset_submit(request: Request, csrf: str = Form(...), token: str = Form(...),
                 password: str = Form(...), db: Session = Depends(get_db)):
    form_session(request, db, csrf)
    row = lookup_token(db, token, 'reset')
    if not row:
        return redirect('/login?notice=expired')
    error = validate_password(password)
    if error:
        return view(request, db, 'reset.html', token=token, error=error, status_code=400)
    user = db.get(User, row.user_id)
    if not user:
        return redirect('/login?notice=expired')
    user.password_hash = hash_password(password)
    user.failed_login_count = 0
    user.locked_until = None
    row.used_at = utcnow()
    # Після скидання пароля завершуємо всі вебсеанси користувача.
    db.execute(update(WebSession).where(WebSession.user_id == user.id).values(user_id=None))
    db.execute(update(WebSession).where(WebSession.pending_user_id == user.id).values(pending_user_id=None))
    db.commit()
    return redirect('/login?notice=reset')


@app.get('/auth/google')
async def google_login(request: Request):
    if not config.GOOGLE_ENABLED:
        return redirect('/login?notice=oautherror')
    return start_google_oidc(request)


@app.get('/auth/google/callback')
async def google_callback(request: Request, db: Session = Depends(get_db)):
    if not config.GOOGLE_ENABLED:
        return redirect('/login?notice=oautherror')
    try:
        info = await finish_google_oidc(request)
    except Exception:
        return redirect('/login?notice=oautherror')
    sub = str(info['sub'])
    email = str(info['email']).strip().lower()
    user = db.scalar(select(User).where(User.google_sub == sub))
    if not user:
        user = db.scalar(select(User).where(User.email == email))
        if user and (not user.is_verified or user.google_sub is not None):
            log_login(db, request, email, False, 'google_email_conflict', user)
            return redirect('/login?notice=googleconflict')
        if user:
            user.google_sub = sub  # Лише підтверджений Google email + верифікований локальний email
        else:
            user = User(email=email, full_name=str(info.get('name') or email.split('@')[0])[:150],
                        role='user', is_verified=True, google_sub=sub)
            db.add(user)
        db.commit()
    if user.is_blocked or (user.locked_until and user.locked_until > utcnow()):
        log_login(db, request, email, False, 'google_blocked', user)
        return redirect('/login?notice=oautherror')
    if user.totp_enabled:
        log_login(db, request, email, False, 'google_2fa_required', user)
        return rotate_auth(request, db, pending_user_id=user.id, to='/login/2fa')
    log_login(db, request, email, True, 'google_oidc', user)
    return rotate_auth(request, db, user_id=user.id, to='/profile?notice=login')


@app.get('/admin')
def admin_panel(request: Request, db: Session = Depends(get_db)):
    admin, problem = require_admin(request, db)
    if problem:
        return problem
    users = db.scalars(select(User).order_by(User.created_at.desc()).limit(250)).all()
    total_users_count = db.scalar(select(func.count()).select_from(User))
    failures = db.execute(select(LoginEvent.email, func.count()).where(
        LoginEvent.result.in_(['wrong_password','2fa_failed','ip_rate_limited','temporary_lock','blocked_by_admin']),
        LoginEvent.created_at >= utcnow()-timedelta(hours=24)
    ).group_by(LoginEvent.email)).all()
    failure_counts = dict(failures)
    page = max(1, min(10000, int(request.query_params.get('page', '1')) if request.query_params.get('page', '1').isdigit() else 1))
    events = db.scalars(select(LoginEvent).order_by(LoginEvent.created_at.desc(), LoginEvent.id.desc()).offset((page-1)*40).limit(40)).all()
    total_events = db.scalar(select(func.count()).select_from(LoginEvent))
    return view(request, db, 'admin.html', users=users, events=events, page=page,
                has_next=page*40 < total_events, total_users=total_users_count, total_events=total_events, failure_counts=failure_counts)


@app.post('/admin/users/{user_id}/block')
def toggle_block(request: Request, user_id: int, csrf: str = Form(...),
                 action: str = Form(...), db: Session = Depends(get_db)):
    form_session(request, db, csrf)
    admin, problem = require_admin(request, db)
    if problem:
        return problem
    target = db.get(User, user_id)
    if not target or target.id == admin.id or target.role == 'admin':
        raise HTTPException(403, 'Не можна змінювати статус адміністратора або неіснуючого користувача.')
    if action not in ('block', 'unblock'):
        raise HTTPException(400, 'Недопустима дія.')
    target.is_blocked = action == 'block'
    target.locked_until = None
    target.failed_login_count = 0
    if target.is_blocked:
        db.execute(update(WebSession).where(WebSession.user_id == target.id).values(user_id=None))
        db.execute(update(WebSession).where(WebSession.pending_user_id == target.id).values(pending_user_id=None))
    db.add(LoginEvent(user_id=target.id, email=target.email, ip_address=ip_of(request),
                      user_agent=f'Адміністратор: {admin.email}', succeeded=True,
                      result='admin_block' if target.is_blocked else 'admin_unblock'))
    db.commit()
    return redirect('/admin?notice=blocked' if target.is_blocked else '/admin?notice=unlocked')
