# Результати локального огляду безпеки (не SonarQube)

Об'єкт: SecureAccountsLab6_RealEmail.zip, стан до локальних виправлень та після них.

Важливо: **SonarQube Server і SonarScanner у середовищі підготовки не запускалися**. Нижче наведено лише висновки прямого перегляду коду, підтверджені змінами та pytest.

| Локальний ID | Ризик у вихідній версії | Місце | Виправлення | Перевірка |
|---|---|---|---|---|
| REVIEW-01 | Пряме повідомлення про вже зареєстрований email (розкриття наявності акаунта) | `app/main.py`, POST `/register` | Нейтральне перенаправлення після CAPTCHA, без повторного відправлення | `test_repeated_registration_does_not_disclose_account_and_does_not_send_again` |
| REVIEW-02 | Можлива відправка email без TLS, якщо `SMTP_SECURITY=none` | `app/mailer.py` | Дозволено тільки `starttls` та `ssl`, перевірка сертифіката стандартним контекстом TLS | `test_smtp_plaintext_mode_is_rejected` |
| REVIEW-03 | Токен в URL міг потрапити до Referer у межах того самого сайту | `app/main.py`, HTTP middleware | `Referrer-Policy: no-referrer` | `test_referer_header_does_not_expose_token_query` |

Початковий набір тестів: **18/18 passed**. Після змін: **21/21 passed** (`python -m pytest -q`).

Залишкові ризики:
- анонімна перевірка існування користувача побічно можлива за часовими відмінностями реакції сервера; потрібне навантажувальне/динамічне тестування;
- для реального розгортання потрібні HTTPS, реальні Turnstile keys, захищене зберігання секретів і моніторинг;
- локальний огляд та pytest не замінюють SonarQube, SCA, DAST або незалежний security review.

Для отримання реального звіту SonarQube виконайте `SONAR_INSTRUCTIONS.md`, а після сканування збережіть показники скриптом `scripts/collect_sonar_metrics.py`.
