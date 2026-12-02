#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
if ! command -v sonar-scanner >/dev/null 2>&1; then
    echo 'SonarScanner CLI не знайдено. Встановіть його за інструкцією SONAR_INSTRUCTIONS.md.' >&2
    exit 1
fi
if [ -z "${SONAR_TOKEN:-}" ]; then
    echo 'Задайте токен лише в терміналі: read -s SONAR_TOKEN; export SONAR_TOKEN' >&2
    exit 1
fi
SONAR_HOST_URL="${SONAR_HOST_URL:-http://localhost:9000}"
echo "Скануємо SecureAccountsLab6 на ${SONAR_HOST_URL}"
sonar-scanner -Dsonar.host.url="${SONAR_HOST_URL}"
echo "Перегляньте результати: ${SONAR_HOST_URL}/dashboard?id=SecureAccountsLab6"
