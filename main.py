import argparse
import json
import logging
import os
import sys
from collections import defaultdict, deque
from ipaddress import ip_address
from pathlib import Path

import matplotlib
import pandas as pd
import requests

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator


HERE = Path(__file__).resolve().parent
SAMPLE_EVE = HERE / "data" / "eve_sample.json"
SAMPLE_VT = HERE / "data" / "virustotal_sample.json"
VT_URL = "https://www.virustotal.com/api/v3/ip_addresses"
TIMEOUT = (4, 12)
EVENT_COLUMNS = ["timestamp", "kind", "src", "dst", "dns_type", "severity", "signature"]
RISK_COLORS = {"низкий": "#587e97", "средний": "#a97933",
               "высокий": "#b6654a", "критический": "#98424b"}
LOGGER = logging.getLogger("monitor")


def positive_int(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("укажи положительное целое число")
    return number


def parse_args():
    parser = argparse.ArgumentParser(description="Анализ журнала Suricata и репутации IP из VirusTotal")
    parser.add_argument("--config", type=Path, help="файл настроек, по умолчанию config.json рядом со скриптом")
    parser.add_argument("--eve", type=Path, help="журнал Suricata EVE в формате JSONL")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--vt-json", type=Path, help="сохранённые ответы VirusTotal по IP")
    source.add_argument("--vt-ip", action="append", metavar="IP", help="проверить указанный публичный IP из журнала через API, можно повторить")
    parser.add_argument("--out", type=Path, help="папка для отчёта, графиков и журнала")
    parser.add_argument("--dns-threshold", type=positive_int, help="минимум DNS-запросов от одного IP")
    parser.add_argument("--window-seconds", type=positive_int, help="длина окна DNS в секундах")
    parser.add_argument("--vt-threshold", type=positive_int, help="минимум отметок malicious в VirusTotal")
    parser.add_argument("--telegram", action="store_true", help="отправить сводку в свой Telegram-чат")
    args = parser.parse_args()
    explicit_vt_file = args.vt_json is not None
    config_path = args.config or HERE / "config.json"
    try:
        if args.config or config_path.exists():
            config = json.loads(config_path.read_text(encoding="utf-8-sig"))
        else:
            config_path = HERE / "config.example.json"
            config = json.loads(config_path.read_text(encoding="utf-8-sig"))
        if not isinstance(config, dict):
            raise ValueError("настройки должны быть JSON-объектом")
        for field in ("eve", "vt_json", "out"):
            value = config.get(field)
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise ValueError(f"{field}: ожидается путь к файлу или папке")
            if value and getattr(args, field) is None:
                setattr(args, field, config_path.parent / value)
        for field, default in (("dns_threshold", 6), ("window_seconds", 60), ("vt_threshold", 3)):
            value = getattr(args, field) or config.get(field, default)
            if type(value) is not int or value < 1:
                raise ValueError(f"{field}: ожидается положительное целое число")
            setattr(args, field, value)
        keys = ("VIRUSTOTAL_API_KEY", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID")
        args.secrets = {}
        for key in keys:
            value = os.getenv(key) or config.get(key.lower(), "")
            if not isinstance(value, str):
                raise ValueError(f"{key.lower()}: ожидается строка")
            args.secrets[key] = value.strip()
    except (OSError, ValueError) as error:
        parser.error(f"не удалось загрузить настройки {config_path.name}: {error}")
    args.eve = args.eve or SAMPLE_EVE
    args.vt_json = args.vt_json or SAMPLE_VT
    args.out = args.out or HERE / "results"
    if args.vt_ip and args.eve.resolve() == SAMPLE_EVE:
        parser.error("для --vt-ip укажи свой журнал через --eve или в настройках")
    if (not (args.vt_ip or explicit_vt_file)
            and args.eve.resolve() != SAMPLE_EVE and args.vt_json.resolve() == SAMPLE_VT):
        parser.error("для своего журнала укажи --vt-json или --vt-ip")
    return args


def normalized_ip(value):
    try:
        return str(ip_address(value)) if isinstance(value, str) else None
    except ValueError:
        return None


def load_eve(path, warnings):
    rows = []
    skipped = 0
    with path.open(encoding="utf-8-sig") as file:
        for line in file:
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                skipped += 1
                continue
            if not isinstance(event, dict) or not isinstance(event.get("event_type"), str):
                skipped += 1
                continue

            dns = event.get("dns")
            alert = event.get("alert")
            dns = dns if isinstance(dns, dict) else {}
            alert = alert if isinstance(alert, dict) else {}
            src = normalized_ip(event.get("src_ip"))
            dst = normalized_ip(event.get("dest_ip"))
            rows.append((event.get("timestamp"), event["event_type"], src, dst,
                         dns.get("type"), alert.get("severity"), alert.get("signature")))

    events = pd.DataFrame(rows, columns=EVENT_COLUMNS)
    events["timestamp"] = pd.to_datetime(events["timestamp"], format="mixed", errors="coerce", utc=True)
    events["severity"] = pd.to_numeric(events["severity"], errors="coerce")
    invalid = events["timestamp"].isna()
    skipped += int(invalid.sum())
    if skipped:
        warnings.append(f"В журнале пропущено строк с ошибками: {skipped}.")
    events = events.loc[~invalid].sort_values("timestamp").reset_index(drop=True)
    if skipped and events.empty:
        raise ValueError(f"В журнале {path.name} нет корректных событий.")
    return events, skipped


def vt_stats(payload):
    stats = payload["data"]["attributes"]["last_analysis_stats"]
    if not isinstance(stats, dict):
        raise ValueError("не найден объект last_analysis_stats")
    counts = {}
    for label in ("malicious", "suspicious", "harmless", "undetected"):
        value = stats.get(label, 0)
        if type(value) is not int or value < 0:
            raise ValueError(f"некорректный счётчик VirusTotal: {label}")
        counts[label] = value
    if "malicious" not in stats:
        raise ValueError("VirusTotal не вернул число отметок malicious")
    return counts


def load_vt_file(path, warnings):
    records = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(records, dict):
        raise ValueError("ожидается JSON-объект вида IP → ответ VirusTotal v3")
    result = {}
    for address, record in records.items():
        ip = normalized_ip(address)
        if ip is None:
            warnings.append("В сохранённых ответах VirusTotal пропущен некорректный IP.")
            continue
        try:
            result[ip] = vt_stats(record)
        except (KeyError, TypeError, ValueError):
            warnings.append(f"Некорректный ответ VirusTotal для {ip}.")
    return result


def load_vt_api(addresses, observed, warnings, key):
    if not key:
        raise ValueError("укажи virustotal_api_key в config.json или VIRUSTOTAL_API_KEY в окружении")
    candidates = []
    for address in addresses:
        ip = normalized_ip(address)
        if ip is None or not ip_address(ip).is_global or ip_address(ip).is_multicast:
            raise ValueError(f"для VirusTotal нужен публичный адрес: {address}")
        if observed is not None and ip not in observed:
            warnings.append(f"VirusTotal: адрес {ip} отсутствует в журнале, запрос пропущен.")
        elif ip not in candidates:
            candidates.append(ip)

    result = {}
    with requests.Session() as session:
        for ip in candidates:
            try:
                response = session.get(f"{VT_URL}/{ip}", headers={"x-apikey": key},
                                       timeout=TIMEOUT, allow_redirects=False)
                if response.status_code != 200:
                    warnings.append(f"VirusTotal: {ip}, HTTP {response.status_code}. Оценка неизвестна.")
                    if response.status_code in (401, 403, 429):
                        break
                    continue
                result[ip] = vt_stats(response.json())
            except requests.RequestException:
                warnings.append(f"VirusTotal: {ip}, не удалось получить ответ API.")
            except (KeyError, TypeError, ValueError):
                warnings.append(f"VirusTotal: {ip}, не удалось разобрать ответ API.")
    return result


def max_dns_window(times, seconds):
    window = deque()
    limit = pd.Timedelta(seconds=seconds)
    best = (0, None, None)
    for stamp in times:
        while window and stamp - window[0] >= limit:
            window.popleft()
        window.append(stamp)
        if len(window) > best[0]:
            best = (len(window), window[0], stamp)
    return best


def add_dns_findings(events, findings, threshold, seconds):
    queries = events.loc[events["kind"].eq("dns") & events["dns_type"].isin(["query", "request"])]
    for ip, group in queries.groupby("src"):
        count, start, end = max_dns_window(group["timestamp"], seconds)
        if count >= threshold:
            findings[ip].append({"source": "Suricata", "rule": "dns_burst", "points": 25,
                                 "details": f"{count} DNS-запросов за окно {seconds} с",
                                 "count": count, "first": start.isoformat(), "last": end.isoformat()})
    return len(queries)


def alert_ip(src, dst, vt, threshold):
    if (vt.get(src) or {}).get("malicious", 0) >= threshold:
        return src
    if (vt.get(dst) or {}).get("malicious", 0) >= threshold:
        return dst
    if src and ip_address(src).is_global:
        return src
    if dst and ip_address(dst).is_global:
        return dst
    if src in vt:
        return src
    if dst in vt:
        return dst
    return src or dst


def add_alert_findings(events, vt, findings, threshold):
    urgent = events.loc[events["kind"].eq("alert") & events["severity"].isin([1, 2])]
    for event in urgent.itertuples(index=False):
        ip = alert_ip(event.src, event.dst, vt, threshold)
        if ip:
            findings[ip].append({"source": "Suricata", "rule": "urgent_alert",
                                 "points": 50 if event.severity == 1 else 35,
                                 "details": str(event.signature or "Сигнатура без названия"),
                                 "severity": int(event.severity), "time": event.timestamp.isoformat(),
                                 "src_ip": event.src, "dest_ip": event.dst})
    return len(urgent)


def risk_level(score):
    if score >= 90:
        return "критический", "simulate_block_and_notify"
    if score >= 70:
        return "высокий", "notify"
    if score >= 35:
        return "средний", "review"
    return "низкий", "log"


def correlate_findings(events, vt, args, have_eve=True):
    endpoints = set(events["src"].dropna()) | set(events["dst"].dropna())
    findings = defaultdict(list)
    dns_count = add_dns_findings(events, findings, args.dns_threshold, args.window_seconds)
    urgent_count = add_alert_findings(events, vt, findings, args.vt_threshold)
    vt_addresses = endpoints & vt.keys() if have_eve else vt.keys()
    for ip in sorted(vt_addresses):
        stats = vt[ip]
        if stats["malicious"] >= args.vt_threshold:
            findings[ip].append({"source": "VirusTotal", "rule": "vt_malicious", "points": 45,
                                 "details": f"Отметок malicious: {stats['malicious']}",
                                 "analysis_stats": stats})

    result = []
    for ip, items in findings.items():
        scores = {}
        for item in items:
            rule = item["rule"]
            scores[rule] = max(scores.get(rule, 0), item["points"])
        sources = sorted({item["source"] for item in items})
        score = min(100, sum(scores.values()))
        level, action = risk_level(score)
        result.append({"ip": ip, "score": score, "risk": level, "sources": sources,
                       "correlated": len(sources) > 1, "action": action, "evidence": items})
    return sorted(result, key=lambda row: (-row["score"], row["ip"])), dns_count, urgent_count


def send_telegram(findings, demo, warnings, secrets):
    eligible = [item for item in findings if item["action"] in ("notify", "simulate_block_and_notify")]
    if not eligible:
        return "no_eligible_findings"
    token = secrets["TELEGRAM_BOT_TOKEN"]
    chat_id = secrets["TELEGRAM_CHAT_ID"]
    if not token or not chat_id:
        warnings.append("Telegram: укажи telegram_bot_token и telegram_chat_id в config.json или в окружении.")
        return "not_configured"

    levels = pd.Series([item["risk"] for item in eligible]).value_counts()
    text = "Учебная сводка" if demo else "Сводка анализа событий ИБ"
    text += f"\nАдресов для приоритетной проверки: {len(eligible)}."
    for level in ("критический", "высокий"):
        text += f"\nРиск {level}: {int(levels.get(level, 0))}"
    try:
        response = requests.post(f"https://api.telegram.org/bot{token}/sendMessage",
                                 json={"chat_id": chat_id, "text": text},
                                 timeout=TIMEOUT, allow_redirects=False)
        if response.status_code == 200 and response.json().get("ok") is True:
            return "sent"
        warnings.append(f"Telegram не подтвердил доставку (HTTP {response.status_code}).")
    except (requests.RequestException, ValueError, AttributeError):
        warnings.append("Не удалось отправить сводку в Telegram.")
    return "failed"


def save_graph(findings, path, no_data=False):
    top = findings[:5][::-1]
    fig, ax = plt.subplots(figsize=(8, 4.5), layout="constrained")
    ax.set_title("IP-адреса с наибольшей оценкой риска", loc="left", pad=15)
    ax.set_xlabel("Баллы риска из 100")
    ax.set_xlim(0, 110)
    ax.set_xticks(range(0, 101, 20))
    ax.spines[["top", "right"]].set_visible(False)
    ax.set_axisbelow(True)
    ax.grid(axis="x", color="#e4e9ed")
    if top:
        bars = ax.barh([row["ip"] for row in top], [row["score"] for row in top],
                       color=[RISK_COLORS[row["risk"]] for row in top], height=0.56)
        ax.bar_label(bars, padding=5)
    else:
        ax.set_yticks([])
        message = "Источники недоступны" if no_data else "Признаки угроз не обнаружены"
        ax.text(0.5, 0.5, message, ha="center", transform=ax.transAxes)
    fig.savefig(path, dpi=150)
    plt.close(fig)


def save_risk_distribution(findings, path, no_data=False):
    levels = list(RISK_COLORS)
    counts = pd.Series([item["risk"] for item in findings], dtype="object").value_counts()
    counts = counts.reindex(levels, fill_value=0)
    fig, ax = plt.subplots(figsize=(7, 4), layout="constrained")
    ax.set_title("Распределение угроз по уровням риска", loc="left", pad=15)
    ax.set_ylabel("Число IP-адресов")
    ax.spines[["top", "right"]].set_visible(False)
    ax.set_axisbelow(True)
    ax.grid(axis="y", color="#e4e9ed")
    ax.set_ylim(0, max(1, counts.max()) * 1.25)
    ax.yaxis.set_major_locator(MaxNLocator(integer=True))
    if no_data:
        ax.set_yticks([])
        ax.text(0.5, 0.5, "Источники недоступны", ha="center", transform=ax.transAxes)
    else:
        bars = ax.bar(levels, counts, color=list(RISK_COLORS.values()), width=0.56)
        ax.bar_label(bars, padding=4)
    fig.savefig(path, dpi=150)
    plt.close(fig)


def show_findings(findings):
    for item in findings:
        message = f"{item['ip']}, {item['risk']} риск ({item['score']}/100)"
        LOGGER.info("%s, действие: %s", message, item["action"])
        if item["action"] == "log":
            continue
        print(f"ВНИМАНИЕ: {message}.")
        for evidence in item["evidence"]:
            print(f"  {evidence['source']}: {evidence['details']}")
        if item["action"] == "simulate_block_and_notify":
            print(f"  Имитация блокировки IP {item['ip']}.")
        elif item["action"] == "review":
            print("  Требуется ручная проверка.")


def run(args):
    warnings = []
    eve_path = args.eve
    have_eve = True
    try:
        events, skipped = load_eve(eve_path, warnings)
    except (OSError, ValueError) as error:
        warnings.append(f"Suricata: {eve_path.name} недоступен или повреждён. {error}")
        events = pd.DataFrame(columns=EVENT_COLUMNS)
        have_eve = False
        skipped = None
    observed = set(events["src"].dropna()) | set(events["dst"].dropna())
    vt_path = args.vt_json
    vt_mode = "api" if args.vt_ip else "demo" if vt_path.resolve() == SAMPLE_VT else "saved_responses"
    warning_count = len(warnings)
    try:
        if args.vt_ip:
            vt = load_vt_api(args.vt_ip, observed if have_eve else None, warnings,
                             args.secrets["VIRUSTOTAL_API_KEY"])
        else:
            vt = load_vt_file(vt_path, warnings)
        vt_status = "ok" if len(warnings) == warning_count else "partial" if vt else "unavailable"
    except (OSError, ValueError) as error:
        warnings.append(f"VirusTotal: источник недоступен. {error}")
        vt = {}
        vt_status = "unavailable"

    demo = eve_path.resolve() == SAMPLE_EVE or vt_mode == "demo"
    findings, dns_count, urgent_count = correlate_findings(events, vt, args, have_eve=have_eve)
    no_data = not have_eve and vt_status == "unavailable"
    print("Учебные данные." if demo else f"Журнал: {eve_path.name}.")
    summary = f"Событий: {len(events)}. DNS-запросов: {dns_count}. Ответов VirusTotal: {len(vt)}."
    print(summary)
    LOGGER.info(summary)
    if findings:
        show_findings(findings)
        print(f"Адресов с признаками угроз: {len(findings)}. Подробности в отчёте.")
    elif no_data:
        print("Источники недоступны. Сделать вывод об угрозах нельзя.")
    else:
        print("Признаки угроз в доступных данных по заданным правилам не обнаружены.")

    save_graph(findings, args.out / "top_risk_ips.png", no_data)
    save_risk_distribution(findings, args.out / "risk_distribution.png", no_data)
    telegram = send_telegram(findings, demo, warnings, args.secrets) if args.telegram else "disabled"
    report = {
        "demo": demo,
        "sources": {"suricata": {"file": eve_path.name, "events": len(events), "skipped": skipped,
                                  "status": ("partial" if skipped else "ok") if have_eve else "unavailable",
                                  "dns_requests": dns_count, "urgent_alerts": urgent_count},
                    "virustotal": {"mode": vt_mode, "status": vt_status, "reports_loaded": len(vt),
                                   "addresses_in_log": len(observed & vt.keys())}},
        "thresholds": {"dns_requests": args.dns_threshold, "dns_window_seconds": args.window_seconds,
                       "vt_malicious": args.vt_threshold},
        "findings": findings,
        "notification": {"console": any(item["action"] != "log" for item in findings), "telegram": telegram},
        "warnings": warnings,
    }
    (args.out / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for warning in warnings:
        LOGGER.warning(warning)
        print(warning, file=sys.stderr)
    LOGGER.info("Сохранены отчёт и два графика. Результат Telegram: %s", telegram)
    print(f"Отчёт, графики и журнал: {args.out.resolve()}")


def main():
    args = parse_args()
    try:
        args.out.mkdir(parents=True, exist_ok=True)
        logging.basicConfig(handlers=[logging.FileHandler(args.out / "run.log", encoding="utf-8")],
                            level=logging.INFO,
                            format="%(asctime)s %(levelname)s %(message)s")
        LOGGER.info("Начат анализ журнала %s", args.eve.name)
        run(args)
    except (OSError, ValueError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 1
    finally:
        logging.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
