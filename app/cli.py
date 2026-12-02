"""Створення першого адміністратора вручну без пароля, закладеного в коді."""
import argparse
import getpass
from sqlalchemy import select
from .db import Base, User, SessionLocal, engine
from .security import hash_password, validate_password
from .mailer import EmailConfigurationError, EmailDeliveryError, send_mail


def main():
    parser = argparse.ArgumentParser(description='SecureAccounts Lab 6')
    subs = parser.add_subparsers(dest='command', required=True)
    create = subs.add_parser('create-admin', help='Створити адміністратора через безпечне введення пароля')
    create.add_argument('--email', required=True)
    create.add_argument('--name', default='Адміністратор')
    test = subs.add_parser('test-email', help='Надіслати реальний тестовий лист на вказану email-адресу')
    test.add_argument('--to', required=True, help='Адреса одержувача тестового листа')
    args = parser.parse_args()
    if args.command == 'test-email':
        try:
            send_mail(args.to, 'SecureAccounts: перевірка реальної пошти',
                      'Це тестовий лист від SecureAccounts Lab 6.\n'
                      'Якщо ви його отримали, SMTP-доставка працює.\n')
        except (EmailConfigurationError, EmailDeliveryError) as exc:
            parser.error(str(exc))
        print(f'SMTP прийняв тестовий лист для {args.to}. Перевірте Inbox і Spam. (Це не гарантує доставки у Inbox.)')
        return
    if args.command == 'create-admin':
        email = args.email.strip().lower()
        if '@' not in email or len(email) > 254:
            parser.error('Неправильний email')
        if not 1 <= len(args.name.strip()) <= 150:
            parser.error('Неправильне ім’я')
        password = getpass.getpass('Пароль адміністратора (приховано): ')
        error = validate_password(password)
        if error:
            parser.error(error)
        if password != getpass.getpass('Повторіть пароль: '):
            parser.error('Паролі не збігаються')
        Base.metadata.create_all(bind=engine)
        with SessionLocal() as db:
            if db.scalar(select(User).where(User.email == email)):
                parser.error('Email вже зареєстровано. Використайте інший email.')
            db.add(User(email=email, full_name=args.name.strip(), password_hash=hash_password(password),
                        is_verified=True, role='admin'))
            db.commit()
        print(f'Адміністратор {email} успішно створений.')


if __name__ == '__main__':
    main()
