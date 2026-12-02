#!/bin/bash
set -e
cd "$(dirname "$0")"
echo 'SecureAccounts Lab 6 — запуск локально на http://127.0.0.1:8000'
if [ ! -d .venv ]; then
  python3 -m venv .venv
fi
source .venv/bin/activate
python -m pip install -r requirements.txt
if [ ! -f .env ]; then
  cp .env.example .env
  echo 'Створено .env із налаштуваннями локальної демонстрації.'
fi
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
