# SonarQube — сканування SecureAccountsLab6 на MacBook

## 1. Запустити локальний SonarQube

Як у прикріпленій методичці: встановіть і відкрийте Docker Desktop, після чого виконайте:

```bash
docker run -d --name sonarqube -p 9000:9000 sonarqube:community
```

Дочекайтеся завершення ініціалізації (`docker logs -f sonarqube`) і відкрийте http://localhost:9000. Початкові дані для першого входу: admin / admin; SonarQube запропонує змінити пароль. Якщо контейнер уже створений, використайте `docker start sonarqube`.

## 2. Створити проєкт

У вебінтерфейсі SonarQube створіть **Local project** із project key `SecureAccountsLab6`. Створіть токен для аналізу проєкту. Не додавайте токен до коду, `.env`, скріншотів або звіту.

## 3. Встановити сканер і запустити аналіз

Офіційні інструкції для SonarScanner CLI: https://docs.sonarsource.com/sonarqube-server/latest/analyzing-source-code/scanners/sonarscanner/

У Terminal у папці проєкту:

```bash
sonar-scanner --version
read -s SONAR_TOKEN
export SONAR_TOKEN
export SONAR_HOST_URL=http://localhost:9000
bash sonar_scan_mac.sh
unset SONAR_TOKEN
```

Якщо аналіз пройшов успішно, SonarQube покаже Quality Gate, Bugs, Vulnerabilities, Security Hotspots, Code Smells та перелік Issues. Дочекайтеся обробки задачі на сервері.

## 4. Зберегти перевірений результат

Знову передайте токен лише у власний термінал:

```bash
read -s SONAR_TOKEN
export SONAR_TOKEN
python3 scripts/collect_sonar_metrics.py
unset SONAR_TOKEN
```

Додайте до звіту реальні значення з `sonarqube_results.json` та 2-3 власні скріншоти: Overview, Issues, Security Hotspots. Потім зробіть повторне сканування після виправлень і зафіксуйте різницю.

**Примітка.** Автоматичні тести (`python3 -m pytest -q`) не є скануванням SonarQube. Звіт, що супроводжує архів, містить результати фактичного локального перегляду коду та тестів, але НЕ підміняє сканування SonarQube.
