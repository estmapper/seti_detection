import os
import time
from flask import Flask, jsonify, send_file
from threat_monitor import load_config, parse_logs, get_cve_info, calculate_risk_score, get_risk_level, respond_to_threat

# Инициализация приложения Flask
app = Flask(__name__)

@app.route('/', methods=['GET'])
def index():
    """Главная страница API. Возвращает приветствие и подсказку."""
    return jsonify({
        "message": "Threat Monitor API (Flask) is running.",
        "endpoints": {
            "/analyze": "POST - Запустить анализ угроз",
            "/report": "GET - Скачать JSON отчёт",
            "/plot": "GET - Показать график"
        }
    })

@app.route('/analyze', methods=['POST'])
def analyze_threats():
    """Основной эндпоинт для запуска анализа."""
    config = load_config()
    raw_threats = parse_logs(config["paths"]["log_file"])
    results = []
    
    # Защита от деления на ноль, если логов нет
    max_count = max((t["count"] for t in raw_threats.values()), default=1)

    for key, data in raw_threats.items():
        if not data["cves"]:
            continue
            
        cve_id = list(data["cves"])[0]
        # Получаем CVSS из Vulners
        cvss = get_cve_info(cve_id, config)
        
        if cvss >= config["thresholds"]["cvss_min"]:
            risk_score = calculate_risk_score(cvss, data["count"], max_count, config)
            risk_level = get_risk_level(risk_score)
            
            results.append({
                "src_ip": data["src_ip"],
                "dest_ip": data["dest_ip"],
                "cve": cve_id,
                "cvss": cvss,
                "risk_score": risk_score,
                "risk_level": risk_level
            })
            respond_to_threat(data["src_ip"], risk_level, config)
            time.sleep(0.1) # Небольшая задержка, чтобы не перегружать API

    return jsonify({
        "status": "success",
        "threats_found": len(results),
        "details": results
    })

@app.route('/report', methods=['GET'])
def get_report():
    """Отдаёт сгенерированный JSON/CSV отчёт."""
    config = load_config()
    fmt = config["paths"]["report_format"]
    file_name = f"threat_report.{fmt}"
    file_path = os.path.join(config["paths"]["report_dir"], file_name)
    
    if os.path.exists(file_path):
        return send_file(file_path, as_attachment=True)
    return jsonify({"error": "Report not found. Run POST /analyze first."}), 404

@app.route('/plot', methods=['GET'])
def get_plot():
    """Отдаёт сгенерированный PNG график для отображения в браузере."""
    config = load_config()
    file_path = os.path.join(config["paths"]["report_dir"], "risk_analysis.png")
    
    if os.path.exists(file_path):
        # mimetype нужен, чтобы браузер понял, что это картинка, а не просто файл
        return send_file(file_path, mimetype='image/png')
    return jsonify({"error": "Plot not found."}), 404

# Точка входа для запуска локально без Docker
if __name__ == '__main__':
    # debug=True позволяет видеть ошибки прямо в браузере при разработке
    app.run(host='0.0.0.0', port=5000, debug=True)