"""
Автоматизированный мониторинг и реагирование на угрозы.
Источники: логи Suricata (EVE JSON) + VirusTotal API (+ Vulners через маппинг сигнатур).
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
matplotlib.use("Agg")  # headless-рендеринг: обязательно для работы без графического интерфейса
import matplotlib.pyplot as plt
import pandas as pd
import requests
import yaml
from dotenv import load_dotenv

# ---------------------------------------------------------------------------
# Константы и веса (Блок А: параметры формулы риска)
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
DEFAULT_CATEGORY_WEIGHT = 0.6

RISK_CRITICAL = 80
RISK_HIGH = 60
RISK_MEDIUM = 30

SIGNATURE_CVE_MAP = {
    "ET EXPLOIT Possible ZyXELs ZynOS Configuration Download Attempt (Contains Passwords)": "CVE-2014-4019",
}

# ---------------------------------------------------------------------------
# Логирование (Блок Б)
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(message)s",
    handlers=[
        logging.FileHandler("threat_monitor.log", encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)
logger = logging.getLogger("threat_monitor")


def load_config(path="config.yaml"):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f)
    except FileNotFoundError:
        logger.error(f"Файл конфигурации {path} не найден.")
        sys.exit(1)
    except yaml.YAMLError as e:
        logger.error(f"Ошибка парсинга конфигурации: {e}")
        sys.exit(1)


def parse_eve_logs(path):
    """Этап 1. Читает реальный Suricata EVE JSON построчно."""
    threats = defaultdict(lambda: {
        "count": 0, "src_ip": "", "dest_ip": "",
        "signature": "", "category": "", "severity": 3,
    })

    if not os.path.exists(path):
        logger.warning(f"Файл логов не найден: {path}")
        return threats

    try:
        with open(path, "r", encoding="utf-8") as f:
            for line_no, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    logger.debug(f"Строка {line_no}: битый JSON, пропускаем.")
                    continue

                if event.get("event_type") != "alert":
                    continue

                alert = event.get("alert", {})
                src = event.get("src_ip", "unknown")
                dst = event.get("dest_ip", "unknown")
                sig = alert.get("signature", "Unknown")
                cat = alert.get("category", "Unknown")
                sev = alert.get("severity", 3)

                key = f"{src}|{sig}"
                t = threats[key]
                t["count"] += 1
                t["src_ip"] = src
                t["dest_ip"] = dst
                t["signature"] = sig
                t["category"] = cat
                t["severity"] = sev
    except Exception as e:
        logger.error(f"Ошибка чтения файла логов: {e}")

    total = sum(t["count"] for t in threats.values())
    logger.info(f"Алертов в логах: {total}, уникальных угроз: {len(threats)}")
    return threats


def is_public_ip(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
        return not (
            ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_multicast or ip.is_reserved or ip.is_unspecified
        )
    except ValueError:
        return False


def get_external_ip(threat):
    """Блок А: выбираем внешний IP для проверки в VirusTotal."""
    src = threat.get("src_ip", "")
    dst = threat.get("dest_ip", "")
    if is_public_ip(dst) and not is_public_ip(src):
        return dst
    if is_public_ip(src):
        return src
    return None


def get_virustotal_score(ip, api_key, config):
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": api_key}
    try:
        r = requests.get(url, headers=headers, timeout=config["api"]["timeout"])
        if r.status_code == 429:
            logger.warning(f"VirusTotal: превышен лимит запросов (429) для {ip}.")
            return 0
        r.raise_for_status()
        stats = (r.json().get("data", {}).get("attributes", {})
                 .get("last_analysis_stats", {}))
        return stats.get("malicious", 0) + stats.get("suspicious", 0)
    except requests.exceptions.Timeout:
        logger.warning(f"VirusTotal: таймаут для {ip}.")
    except requests.exceptions.RequestException as e:
        logger.warning(f"VirusTotal: ошибка запроса для {ip}: {e}")
    return 0


def get_vulners_cvss(cve_id, config):
    api_key = os.getenv("VULNERS_API_KEY", "")
    if not api_key:
        return None
    url = "https://vulners.com/api/v3/search/lucene/"
    try:
        r = requests.get(url, params={"query": cve_id}, timeout=config["api"]["timeout"])
        if r.status_code == 429:
            logger.warning("Vulners: превышен лимит запросов (429).")
            return None
        r.raise_for_status()
        docs = r.json().get("data", {}).get("documents", [])
        if docs:
            return docs[0].get("cvss", {}).get("score")
    except requests.exceptions.RequestException as e:
        logger.warning(f"Vulners: ошибка запроса для {cve_id}: {e}")
    return None


def calculate_risk_score(severity, category, count, max_count, vt_malicious=0, cvss=None):
    base = SEVERITY_BASE.get(severity, 10) * CATEGORY_WEIGHTS.get(category, DEFAULT_CATEGORY_WEIGHT)
    freq = (count / max_count) * 20 if max_count > 0 else 0
    vt = (min(vt_malicious, 20) / 20) * 20
    cvss_bonus = (cvss / 10) * 15 if cvss else 0
    return round(min(base + freq + vt + cvss_bonus, 100), 2)


def get_risk_level(score):
    if score >= RISK_CRITICAL:
        return "Критический"
    if score >= RISK_HIGH:
        return "Высокий"
    if score >= RISK_MEDIUM:
        return "Средний"
    return "Низкий"


def respond_to_threat(src_ip, signature, level):
    if level == "Критический":
        logger.critical(f"🚨 КРИТИЧЕСКИЙ: имитация блокировки {src_ip} ({signature}) на фаерволе.")
    elif level == "Высокий":
        logger.warning(f"⚠️ ВЫСОКИЙ: уведомление администратору об угрозе {src_ip} ({signature}).")
    elif level == "Средний":
        logger.info(f"🔶 СРЕДНИЙ: угроза {src_ip} ({signature}) поставлена в очередь на разбор.")
    else:
        logger.info(f"🔵 НИЗКИЙ: событие {src_ip} ({signature}) записано в журнал.")


def save_report(df, config):
    report_dir = config["paths"]["report_dir"]
    fmt = config["paths"]["report_format"]
    os.makedirs(report_dir, exist_ok=True)

    if fmt == "csv":
        path = os.path.join(report_dir, "threat_report.csv")
        df.to_csv(path, index=False, encoding="utf-8")
    else:
        path = os.path.join(report_dir, "threat_report.json")
        df.to_json(path, orient="records", force_ascii=False, indent=2)

    logger.info(f"Отчёт сохранён: {path}")


def build_plots(df, config):
    report_dir = config["paths"]["report_dir"]
    os.makedirs(report_dir, exist_ok=True)

    fig, axes = plt.subplots(1, 2, figsize=(14, 6))

    top = df.groupby("category").size().sort_values(ascending=False).head(5)
    axes[0].barh(top.index, top.values, color="steelblue")
    axes[0].set_xlabel("Количество алертов")
    axes[0].set_title("Топ-5 категорий атак")
    axes[0].invert_yaxis()

    levels = df["risk_level"].value_counts()
    colors_map = {
        "Критический": "#d32f2f",
        "Высокий": "#f57c00",
        "Средний": "#fbc02d",
        "Низкий": "#388e3c",
    }
    colors = [colors_map.get(l, "#9e9e9e") for l in levels.index]
    axes[1].pie(levels.values, labels=levels.index, autopct="%1.1f%%", colors=colors)
    axes[1].set_title("Распределение угроз по уровню риска")

    plt.tight_layout()
    path = os.path.join(report_dir, "risk_analysis.png")
    plt.savefig(path, dpi=150)
    plt.close(fig)
    logger.info(f"График сохранён: {path}")


def run_analysis(config):
    load_dotenv()
    threats = parse_eve_logs(config["paths"]["log_file"])
    if not threats:
        logger.warning("Алерты не найдены. Отчёт и график не создаются.")
        return [], pd.DataFrame()

    max_count = max(t["count"] for t in threats.values())
    vt_key = os.getenv("VIRUSTOTAL_API_KEY", "")
    max_vt = config["api"]["max_vt_checks_per_run"]
    vt_delay = config["api"]["vt_delay_seconds"]

    results = []
    vt_checks = 0

    for key, t in threats.items():
        external_ip = get_external_ip(t)
        vt_malicious = 0

        if external_ip and vt_key and vt_checks < max_vt:
            vt_malicious = get_virustotal_score(external_ip, vt_key, config)
            vt_checks += 1
            time.sleep(vt_delay)
        elif external_ip and not vt_key:
            logger.info(f"VT ключ отсутствует — {external_ip} без обогащения (демо-режим).")

        cvss = None
        cve = SIGNATURE_CVE_MAP.get(t["signature"])
        if cve:
            cvss = get_vulners_cvss(cve, config)

        risk = calculate_risk_score(
            t["severity"], t["category"], t["count"], max_count, vt_malicious, cvss
        )
        level = get_risk_level(risk)

        results.append({
            "src_ip": t["src_ip"],
            "dest_ip": t["dest_ip"],
            "signature": t["signature"],
            "category": t["category"],
            "severity": t["severity"],
            "event_count": t["count"],
            "checked_external_ip": external_ip,
            "vt_malicious": vt_malicious,
            "cve": cve,
            "cvss": cvss,
            "risk_score": risk,
            "risk_level": level,
        })

        respond_to_threat(t["src_ip"], t["signature"], level)

    df = pd.DataFrame(results)

    # Сортировка результатов перед сохранением
    risk_order = {"Критический": 0, "Высокий": 1, "Средний": 2, "Низкий": 3}
    df["risk_rank"] = df["risk_level"].map(risk_order)
    df_sorted = df.sort_values(by=["risk_rank", "event_count"], ascending=[True, False])
    df_sorted = df_sorted.drop(columns=["risk_rank"])

    save_report(df_sorted, config)
    build_plots(df_sorted, config)
    return results, df_sorted


def main():
    load_dotenv()
    parser = argparse.ArgumentParser(description="Автоматизированный мониторинг угроз")
    parser.add_argument("--log-file", type=str, help="Путь к файлу логов")
    parser.add_argument("--format", type=str, choices=["json", "csv"],
                        help="Формат отчёта (переопределяет config.yaml)")
    args = parser.parse_args()

    config = load_config()
    if args.log_file:
        config["paths"]["log_file"] = args.log_file
    if args.format:
        config["paths"]["report_format"] = args.format

    results, _ = run_analysis(config)
    logger.info(f"Анализ завершён. Найдено угроз: {len(results)}")


if __name__ == "__main__":
    main()