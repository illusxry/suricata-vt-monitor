# Автоматизированный мониторинг и реагирование на угрозы

Итоговое ДЗ по Python. Евсеев Владислав Олегович.

Скрипт читает журнал Suricata, проверяет репутацию IP по данным VirusTotal и показывает подозрительные события. В комплекте есть учебный журнал и примеры ответов VirusTotal. С ними проект запускается локально.

## Запуск

```bash
python -m pip install -r requirements.txt
python main.py
```

Нужен Python 3.8 или новее. В папке `results` появятся `report.json`, два графика (`top_risk_ips.png` и `risk_distribution.png`) и журнал `run.log`.

## Задание повышенной сложности

### Блок А. Оценка риска

События Suricata и ответы VirusTotal связываются по IP. Формула `балл = min(100, DNS + Suricata + VirusTotal)`.

- DNS — 25 баллов за 6 или больше запросов от одного IP в течение 60 секунд.
- Suricata — 50 баллов за приоритет 1 или 35 за приоритет 2. При повторе учитывается максимальный балл.
- VirusTotal — 45 баллов за 3 или больше отметок `malicious`.

При 90–100 баллах выводится имитация блокировки, а при 70–89 баллах — предупреждение. Оба уровня попадают в сводку при запуске с `--telegram`. При 35–69 баллах скрипт предлагает ручную проверку, при 1–34 записывает событие в журнал и отчёт. Отдельный график показывает распределение по четырём уровням.

### Блок Б. Настройки и тесты

Пути, пороги и ключи задаются в локальном `config.json`. Его можно создать из `config.example.json`. Параметры командной строки имеют приоритет над настройками из файла. Тайм-аут, HTTP 429 и ошибки чтения записываются через `logging`. Скрипт продолжает анализ с доступными данными.

```bash
python main.py --help
python main.py --dns-threshold 7 --window-seconds 45
python -m unittest -v
```

## Свой журнал и Telegram

Для запроса к VirusTotal укажи `virustotal_api_key` в `config.json` и передай публичный IP из своего журнала через `--vt-ip`. Для сохранённых ответов есть параметр `--vt-json`. Формат показан в `data/virustotal_sample.json`.

```bash
python main.py --eve eve.json --vt-json virustotal.json --out results_local
```

Для уведомлений нажми **Start** в чате с ботом, укажи `telegram_bot_token` и `telegram_chat_id` в `config.json` и запусти `python main.py --telegram`.

Проверено на Python 3.8 и 3.12. Отдельно проверены запрос к VirusTotal и доставка в Telegram.

[Формат EVE](https://docs.suricata.io/en/suricata-8.0.3/upgrade/8.0-dns-logging-changes.html) · [VirusTotal API](https://docs.virustotal.com/reference/ip-info) · [Telegram Bot API](https://core.telegram.org/bots/api#sendmessage)
