"""
Автоматизированный мониторинг угроз.
Источники: Suricata EVE JSON + VirusTotal + Vulners.
"""
import argparse
import ipaddress
import json
import logging
import os
import sys
import time
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import requests
import yaml
from dotenv import load_dotenv

# ---------------------------------------------------------------------------
# Константы
# ---------------------------------------------------------------------------
SEVERITY_BASE = {1: 40, 2: 25, 3: 10}

CATEGORY_WEIGHTS = {
    "A Network Trojan was detected": 1.5,
    "Attempted Administrator Privilege Gain": 1.5,
    "Web Application Attack": 1.3,
    "Attempted Information Leak": 1.1,
    "Detection of a Network Scan": 1.0,
    "Misc Attack": 0.8,
    "Generic Protocol Command Decode": 0.5,
    "Potential Corporate Privacy Violation": 0.3,
    "Not Suspicious Traffic": 0.1,
}
DEFAULT_WEIGHT = 0.6

# Маппинг сигнатур на CVE (для Vulners)
SIGNATURE_CVE_MAP = {
    "ET EXPLOIT Possible ZyXELs ZynOS Configuration Download Attempt (Contains Passwords)": "CVE-2014-4019",
}

# ---------------------------------------------------------------------------
# Логирование
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(message)s",
    handlers=[
        logging.FileHandler("threat_monitor.log", encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Конфиг
# ---------------------------------------------------------------------------
def load_config(path="config.yaml"):
    try:
        with open(path, encoding="utf-8") as f:
            return yaml.safe_load(f)
    except Exception as e:
        logger.error(f"Ошибка конфигурации: {e}")
        sys.exit(1)


# ---------------------------------------------------------------------------
# Парсинг логов Suricata
# ---------------------------------------------------------------------------
def parse_eve_logs(path):
    threats = defaultdict(lambda: {
        "count": 0, "src_ip": "", "dest_ip": "",
        "signature": "", "category": "", "severity": 3,
    })

    if not os.path.exists(path):
        logger.warning(f"Файл не найден: {path}")
        return threats

    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue

                if event.get("event_type") != "alert":
                    continue

                alert = event.get("alert", {})
                key = f"{event.get('src_ip')}|{alert.get('signature')}"
                t = threats[key]
                t["count"] += 1
                t["src_ip"] = event.get("src_ip", "")
                t["dest_ip"] = event.get("dest_ip", "")
                t["signature"] = alert.get("signature", "")
                t["category"] = alert.get("category", "")
                t["severity"] = alert.get("severity", 3)
    except Exception as e:
        logger.error(f"Ошибка чтения логов: {e}")

    logger.info(f"Алертов: {sum(t['count'] for t in threats.values())}, уникальных угроз: {len(threats)}")
    return threats


# ---------------------------------------------------------------------------
# Работа с IP
# ---------------------------------------------------------------------------
def is_public_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local
                    or a.is_multicast or a.is_reserved or a.is_unspecified)
    except ValueError:
        return False


def get_external_ip(threat):
    src, dst = threat["src_ip"], threat["dest_ip"]
    if is_public_ip(dst) and not is_public_ip(src):
        return dst
    if is_public_ip(src):
        return src
    return None


# ---------------------------------------------------------------------------
# API: VirusTotal
# ---------------------------------------------------------------------------
def get_vt_score(ip, api_key, timeout):
    if not api_key:
        return 0
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    try:
        r = requests.get(url, headers={"x-apikey": api_key}, timeout=timeout)
        if r.status_code == 429:
            logger.warning(f"VT: лимит запросов (429) для {ip}")
            return 0
        r.raise_for_status()
        stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return stats.get("malicious", 0) + stats.get("suspicious", 0)
    except requests.exceptions.Timeout:
        logger.warning(f"VT: таймаут для {ip}")
    except requests.exceptions.RequestException as e:
        logger.warning(f"VT: ошибка для {ip}: {e}")
    return 0


# ---------------------------------------------------------------------------
# API: Vulners
# ---------------------------------------------------------------------------
def get_vulners_cvss(cve_id, timeout):
    api_key = os.getenv("VULNERS_API_KEY", "")
    if not api_key:
        return None
    try:
        r = requests.get(
            "https://vulners.com/api/v3/search/lucene/",
            params={"query": cve_id},
            timeout=timeout,
        )
        if r.status_code == 429:
            return None
        r.raise_for_status()
        docs = r.json().get("data", {}).get("documents", [])
        if docs:
            return docs[0].get("cvss", {}).get("score")
    except requests.exceptions.RequestException as e:
        logger.warning(f"Vulners: ошибка для {cve_id}: {e}")
    return None


# ---------------------------------------------------------------------------
# Формула риска
# ---------------------------------------------------------------------------
def calculate_risk(severity, category, count, max_count, vt=0, cvss=None):
    base = SEVERITY_BASE.get(severity, 10) * CATEGORY_WEIGHTS.get(category, DEFAULT_WEIGHT)
    freq = (count / max_count) * 20 if max_count else 0
    vt_score = (min(vt, 20) / 20) * 20
    cvss_bonus = (cvss / 10) * 15 if cvss else 0
    return round(min(base + freq + vt_score + cvss_bonus, 100), 2)


def get_risk_level(score, cfg):
    if score >= cfg["thresholds"]["risk_critical"]:
        return "Критический"
    if score >= cfg["thresholds"]["risk_high"]:
        return "Высокий"
    if score >= cfg["thresholds"]["risk_medium"]:
        return "Средний"
    return "Низкий"


# ---------------------------------------------------------------------------
# Реагирование
# ---------------------------------------------------------------------------
def respond(ip, sig, level):
    if level == "Критический":
        logger.critical(f"🚨 БЛОКИРОВКА {ip}: {sig}")
    elif level == "Высокий":
        logger.warning(f"⚠️ УВЕДОМЛЕНИЕ по {ip}: {sig}")
    elif level == "Средний":
        logger.info(f"🔶 В ОЧЕРЕДЬ {ip}: {sig}")
    else:
        logger.info(f"🔵 ЛОГ {ip}: {sig}")


# ---------------------------------------------------------------------------
# Отчёты и графики
# ---------------------------------------------------------------------------
def save_report(df, cfg):
    os.makedirs(cfg["paths"]["report_dir"], exist_ok=True)
    fmt = cfg["paths"]["report_format"]
    path = os.path.join(cfg["paths"]["report_dir"], f"threat_report.{fmt}")
    if fmt == "csv":
        df.to_csv(path, index=False, encoding="utf-8")
    else:
        df.to_json(path, orient="records", force_ascii=False, indent=2)
    logger.info(f"Отчёт: {path}")


def save_plots(df, cfg):
    out = cfg["paths"]["report_dir"]
    os.makedirs(out, exist_ok=True)

    # График 1: топ-5 категорий
    top = df.groupby("category").size().nlargest(5)
    plt.figure(figsize=(10, 5))
    plt.barh(top.index, top.values, color="steelblue")
    plt.xlabel("Количество алертов")
    plt.title("Топ-5 категорий атак")
    plt.gca().invert_yaxis()
    plt.tight_layout()
    plt.savefig(os.path.join(out, "top_categories.png"), dpi=150)
    plt.close()

    # График 2: распределение по уровням риска (Блок А)
    levels = df["risk_level"].value_counts()
    colors = {"Критический": "#d32f2f", "Высокий": "#f57c00",
              "Средний": "#fbc02d", "Низкий": "#388e3c"}
    plt.figure(figsize=(7, 7))
    plt.pie(levels.values, labels=levels.index, autopct="%1.1f%%",
            colors=[colors.get(x, "#999") for x in levels.index])
    plt.title("Распределение угроз по уровню риска")
    plt.tight_layout()
    plt.savefig(os.path.join(out, "risk_levels.png"), dpi=150)
    plt.close()

    logger.info(f"Графики: {out}/top_categories.png, {out}/risk_levels.png")


# ---------------------------------------------------------------------------
# Основной цикл
# ---------------------------------------------------------------------------
def run(cfg):
    load_dotenv()
    threats = parse_eve_logs(cfg["paths"]["log_file"])
    if not threats:
        logger.warning("Угроз не найдено.")
        return []

    vt_key = os.getenv("VIRUSTOTAL_API_KEY", "")
    max_vt = cfg["api"]["max_vt_checks"]
    timeout = cfg["api"]["timeout"]
    max_count = max(t["count"] for t in threats.values())

    results = []
    vt_used = 0

    for t in threats.values():
        ext_ip = get_external_ip(t)
        vt = 0
        if ext_ip and vt_key and vt_used < max_vt:
            vt = get_vt_score(ext_ip, vt_key, timeout)
            vt_used += 1
            time.sleep(cfg["api"]["vt_delay"])

        cvss = None
        cve = SIGNATURE_CVE_MAP.get(t["signature"])
        if cve:
            cvss = get_vulners_cvss(cve, timeout)

        risk = calculate_risk(t["severity"], t["category"], t["count"], max_count, vt, cvss)
        level = get_risk_level(risk, cfg)

        results.append({
            "src_ip": t["src_ip"],
            "dest_ip": t["dest_ip"],
            "signature": t["signature"],
            "category": t["category"],
            "severity": t["severity"],
            "event_count": t["count"],
            "external_ip": ext_ip,
            "vt_malicious": vt,
            "cve": cve,
            "cvss": cvss,
            "risk_score": risk,
            "risk_level": level,
        })

        respond(t["src_ip"], t["signature"], level)

    df = pd.DataFrame(results)
    save_report(df, cfg)
    save_plots(df, cfg)
    return results


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="Мониторинг угроз (консоль)")
    parser.add_argument("--log-file", help="Путь к логам")
    parser.add_argument("--format", choices=["json", "csv"], help="Формат отчёта")
    args = parser.parse_args()

    cfg = load_config()
    if args.log_file:
        cfg["paths"]["log_file"] = args.log_file
    if args.format:
        cfg["paths"]["report_format"] = args.format

    results = run(cfg)
    logger.info(f"Готово. Угроз: {len(results)}")


if __name__ == "__main__":
    main()