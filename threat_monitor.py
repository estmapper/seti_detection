import argparse
import json
import logging
import os
import sys
import time
import random
from collections import defaultdict
import pandas as pd
import matplotlib
matplotlib.use('Agg') # Важно для работы в Docker/Flask без графического интерфейса
import matplotlib.pyplot as plt
import requests
import yaml
from dotenv import load_dotenv

# Настройка логирования (Блок Б)
logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

def load_config(config_path="config.yaml"):
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f)
    except Exception as e:
        logger.error(f"Ошибка загрузки конфига: {e}")
        sys.exit(1)

def parse_logs(log_file):
    """Этап 1: Парсинг логов Suricata"""
    threats = defaultdict(lambda: {"count": 0, "cves": set(), "src_ip": ""})
    if not os.path.exists(log_file):
        logger.warning(f"Файл логов {log_file} не найден. Пропускаем.")
        return threats

    try:
        with open(log_file, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    event = json.loads(line)
                    if event.get("event_type") == "alert":
                        alert = event.get("alert", {})
                        src_ip = event.get("src_ip", "unknown")
                        cve = alert.get("cve")
                        sig = alert.get("signature", "Unknown")
                        
                        key = f"{src_ip}_{sig}"
                        threats[key]["count"] += 1
                        threats[key]["src_ip"] = src_ip
                        if cve: threats[key]["cves"].add(cve)
                except json.JSONDecodeError:
                    continue # Игнорируем битые строки
    except Exception as e:
        logger.error(f"Критическая ошибка чтения логов: {e}")
    
    return threats

def get_vulners_cvss(cve_id, config):
    """Инструмент 1: Vulners API (Поиск CVSS)"""
    url = f"https://vulners.com/api/v3/search/lucene/?query={cve_id}"
    try:
        response = requests.get(url, timeout=config["api"]["timeout"])
        response.raise_for_status()
        data = response.json()
        if data.get("data", {}).get("documents"):
            return data["data"]["documents"][0].get("cvss", {}).get("score", 5.0)
    except requests.exceptions.RequestException as e:
        logger.warning(f"Vulners API недоступен для {cve_id}: {e}. Используем CVSS=5.0.")
    return 5.0

def get_virustotal_score(ip, api_key):
    """Инструмент 2: VirusTotal API (Репутация IP)"""
    if not api_key:
        logger.warning(f"VT API ключ отсутствует. Имитируем оценку для IP {ip}.")
        return random.randint(0, 5) # Демо-режим

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": api_key}
    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 429:
            logger.warning("VirusTotal: Превышен лимит запросов (429).")
            return 0
        response.raise_for_status()
        data = response.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return stats.get("malicious", 0) + stats.get("suspicious", 0)
    except Exception as e:
        logger.warning(f"Ошибка VT API для {ip}: {e}.")
        return 0

def calculate_risk_score(cvss, vt_score, count, max_count, config):
    """Блок А: Формула оценки риска (Корреляция данных)"""
    # Нормализация: CVSS (0-10) -> 50%, VT (0-10) -> 30%, Частота -> 20%
    cvss_norm = (cvss / 10.0) * 50
    vt_norm = min((vt_score / 10.0) * 30, 30) # Ограничиваем вклад VT 30 баллами
    freq_norm = (count / max_count) * 20 if max_count > 0 else 0
    
    return round(cvss_norm + vt_norm + freq_norm, 2)

def get_risk_level(score, config):
    if score >= config["thresholds"]["risk_critical"]: return "Критический"
    if score >= config["thresholds"]["risk_high"]: return "Высокий"
    if score >= config["thresholds"]["risk_medium"]: return "Средний"
    return "Низкий"

def respond_to_threat(ip, level):
    """Этап 3: Реагирование"""
    if level == "Критический":
        logger.critical(f"🚨 БЛОКИРОВКА: IP {ip} добавлен в Blacklist фаервола (Имитация).")
    elif level == "Высокий":
        logger.warning(f"⚠️ УВЕДОМЛЕНИЕ: Отправлен алерт администратору по IP {ip}.")
    else:
        logger.info(f"ℹ️ ЛОГИРОВАНИЕ: Событие по IP {ip} записано в журнал.")

def generate_reports(results, config):
    """Этап 4: Отчёты и графики"""
    os.makedirs(config["paths"]["report_dir"], exist_ok=True)
    df = pd.DataFrame(results)
    
    # Сохранение отчёта
    fmt = config["paths"]["report_format"]
    report_path = os.path.join(config["paths"]["report_dir"], f"threat_report.{fmt}")
    if fmt == "csv": df.to_csv(report_path, index=False, encoding="utf-8")
    else: df.to_json(report_path, orient="records", force_ascii=False, indent=4)
    logger.info(f"✅ Отчёт сохранён: {report_path}")

    # Графики
    plt.figure(figsize=(10, 5))
    
    plt.subplot(1, 2, 1)
    # Если данных мало, pie chart может выглядеть странно, но для ТЗ подходит
    risk_counts = df["risk_level"].value_counts()
    colors = {'Критический':'red', 'Высокий':'orange', 'Средний':'yellow', 'Низкий':'green'}
    plt.pie(risk_counts, labels=risk_counts.index, autopct='%1.1f%%', 
            colors=[colors.get(x, 'gray') for x in risk_counts.index])
    plt.title("Распределение угроз по уровню риска")
    
    plt.subplot(1, 2, 2)
    top_ips = df.sort_values("event_count", ascending=False).head(5)
    plt.barh(top_ips["src_ip"], top_ips["event_count"], color="skyblue")
    plt.title("Топ-5 источников атак")
    plt.xlabel("Количество событий")
    
    plt.tight_layout()
    plot_path = os.path.join(config["paths"]["report_dir"], "risk_analysis.png")
    plt.savefig(plot_path, dpi=300)
    logger.info(f"✅ График сохранён: {plot_path}")

def run_analysis(config):
    """Основная функция анализа, вызывается и из CLI, и из Flask"""
    vt_key = os.getenv("VIRUSTOTAL_API_KEY", "")
    
    raw_threats = parse_logs(config["paths"]["log_file"])
    if not raw_threats: return []

    results = []
    max_count = max(t["count"] for t in raw_threats.values())

    for key, data in raw_threats.items():
        if not data["cves"]: continue
        
        cve_id = list(data["cves"])[0]
        cvss = get_vulners_cvss(cve_id, config)
        vt_score = get_virustotal_score(data["src_ip"], vt_key)
        
        if cvss >= config["thresholds"]["cvss_min"]:
            risk_score = calculate_risk_score(cvss, vt_score, data["count"], max_count, config)
            risk_level = get_risk_level(risk_score, config)
            
            results.append({
                "src_ip": data["src_ip"],
                "cve": cve_id,
                "cvss": cvss,
                "vt_malicious": vt_score,
                "event_count": data["count"],
                "risk_score": risk_score,
                "risk_level": risk_level
            })
            
            respond_to_threat(data["src_ip"], risk_level)
            time.sleep(0.2) # Защита от Rate Limit

    if results:
        generate_reports(results, config)
    return results

def main():
    load_dotenv()
    parser = argparse.ArgumentParser(description="Мониторинг угроз")
    parser.add_argument("--log-file", type=str, help="Путь к логам")
    parser.add_argument("--format", type=str, choices=["json", "csv"], help="Формат отчёта")
    args = parser.parse_args()

    config = load_config()
    if args.log_file: config["paths"]["log_file"] = args.log_file
    if args.format: config["paths"]["report_format"] = args.format

    logger.info("Запуск анализа угроз...")
    results = run_analysis(config)
    logger.info(f"Анализ завершён. Найдено угроз: {len(results)}")

if __name__ == "__main__":
    main()