"""Реальна доставка повідомлень на довільну адресу через SMTP (без демопошти)."""
import logging
import os
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr, parseaddr

logger = logging.getLogger(__name__)


class EmailConfigurationError(RuntimeError):
    """Поштова доставка не налаштована власником застосунку."""


class EmailDeliveryError(RuntimeError):
    """SMTP-провайдер відхилив лист або з’єднання завершилося помилкою."""


def smtp_settings() -> dict:
    """Параметри відправника. Кожен зареєстрований користувач — одержувач."""
    host = os.getenv('SMTP_HOST', '').strip()
    port_str = os.getenv('SMTP_PORT', '587').strip()
    username = os.getenv('SMTP_USERNAME', '').strip()
    password = os.getenv('SMTP_PASSWORD', '')
    sender = os.getenv('SMTP_FROM', '').strip() or username
    security = os.getenv('SMTP_SECURITY', 'starttls').strip().lower()
    if not host or not sender or not port_str.isdigit() or not 1 <= int(port_str) <= 65535:
        raise EmailConfigurationError('Пошта не налаштована: заповніть SMTP_HOST, SMTP_FROM (або SMTP_USERNAME), SMTP_PORT у файлі .env.')
    if '\r' in sender or '\n' in sender or parseaddr(sender)[1] != sender or '@' not in sender:
        raise EmailConfigurationError('Вкажіть коректну email-адресу відправника в SMTP_FROM.')
    if security not in ('starttls', 'ssl'):
        raise EmailConfigurationError('Відправлення без TLS заборонене. SMTP_SECURITY має бути starttls або ssl.')
    if bool(username) != bool(password):
        raise EmailConfigurationError('Для SMTP-авторизації вкажіть одночасно SMTP_USERNAME та SMTP_PASSWORD.')
    if host.lower() == 'smtp.gmail.com' and not (username and password):
        raise EmailConfigurationError('Для Gmail потрібно заповнити SMTP_USERNAME і SMTP_PASSWORD (пароль застосунку).')
    return {'host': host, 'port': int(port_str), 'username': username,
            'password': password, 'sender': sender, 'security': security}


def send_mail(recipient: str, subject: str, content: str) -> None:
    """Передати лист справжньому SMTP-серверу або повідомити про помилку.

    Немає підміни відправлення локальним записом та немає фіксованого списку
    адресатів — лист надсилається на email, вказаний користувачем.
    """
    settings = smtp_settings()
    if not recipient or any(c in recipient for c in ('\r', '\n')) or parseaddr(recipient)[1] != recipient or '@' not in recipient:
        raise EmailDeliveryError('Некоректна email-адреса одержувача.')
    message = EmailMessage()
    message['From'] = formataddr(('SecureAccounts', settings['sender']))
    message['To'] = recipient
    message['Subject'] = subject
    message.set_content(content)
    try:
        if settings['security'] == 'ssl':
            with smtplib.SMTP_SSL(settings['host'], settings['port'], timeout=20,
                                  context=ssl.create_default_context()) as server:
                server.ehlo()
                if settings['username']:
                    server.login(settings['username'], settings['password'])
                server.send_message(message)
        else:
            with smtplib.SMTP(settings['host'], settings['port'], timeout=20) as server:
                server.ehlo()
                server.starttls(context=ssl.create_default_context())
                server.ehlo()
                if settings['username']:
                    server.login(settings['username'], settings['password'])
                server.send_message(message)
    except (smtplib.SMTPException, OSError, TimeoutError) as error:
        logger.exception('SMTP delivery failed (recipient=%s)', recipient)
        raise EmailDeliveryError('SMTP не прийняв лист. Перевірте сервер, облікові дані та поштові ліміти.') from error
