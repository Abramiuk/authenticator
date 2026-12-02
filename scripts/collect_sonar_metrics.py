#!/usr/bin/env python3
"""Збирає реальні результати вже виконаного сканування SonarQube через API."""
import base64
import json
import os
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen

HOST = os.getenv('SONAR_HOST_URL', 'http://localhost:9000').rstrip('/')
TOKEN = os.getenv('SONAR_TOKEN', '')
PROJECT = os.getenv('SONAR_PROJECT_KEY', 'SecureAccountsLab6')
if not TOKEN:
    raise SystemExit('Спочатку встановіть SONAR_TOKEN як змінну середовища.')

def api(path, params):
    url = HOST + path + '?' + urlencode(params)
    # BasicAuth: token as username, empty password.
    auth = base64.b64encode((TOKEN + ':').encode()).decode()
    req = Request(url, headers={'Authorization': 'Basic ' + auth, 'Accept': 'application/json'})
    with urlopen(req, timeout=20) as response:
        return json.load(response)

metrics = ['bugs','vulnerabilities','security_hotspots','code_smells',
           'reliability_rating','security_rating','sqale_rating',
           'duplicated_lines_density','ncloc','coverage']
result = {'project': PROJECT, 'host': HOST,
          'measures': api('/api/measures/component', {'component':PROJECT, 'metricKeys':','.join(metrics)}),
          'quality_gate': api('/api/qualitygates/project_status', {'projectKey':PROJECT}),
          'issues': api('/api/issues/search', {'componentKeys':PROJECT, 'ps':100, 'p':1}),
          'hotspots': api('/api/hotspots/search', {'projectKey':PROJECT, 'ps':100, 'p':1})}
path = Path('sonarqube_results.json')
path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
print('Фактичні результати SonarQube записані до:', path.resolve())
print('Не публікуйте файл, поки не перевірите вміст на чутливі дані.')
