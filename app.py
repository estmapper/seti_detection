import os
from flask import Flask, jsonify, send_file
from dotenv import load_dotenv

# Импортируем только то, что точно есть в новом threat_monitor.py
from threat_monitor import load_config, run_analysis

load_dotenv()
app = Flask(__name__)


@app.route('/')
def index():
    return jsonify({
        "message": "Threat Monitor API (Flask) запущен успешно.",
        "instructions": {
            "POST /analyze": "Запустить анализ логов (занимает около минуты из-за API)",
            "GET /report": "Скачать JSON/CSV отчёт",
            "GET /plot": "Показать график рисков"
        }
    })


@app.route('/analyze', methods=['POST'])
def analyze():
    """Запуск полного цикла анализа"""
    config = load_config()
    # run_analysis возвращает список результатов и pandas DataFrame
    results, df = run_analysis(config)

    return jsonify({
        "status": "success",
        "threats_found": len(results),
        "details": results
    })


@app.route('/report')
def get_report():
    """Отдаёт сгенерированный отчёт"""
    config = load_config()
    fmt = config["paths"]["report_format"]
    file_path = os.path.join(config["paths"]["report_dir"], f"threat_report.{fmt}")

    if os.path.exists(file_path):
        return send_file(file_path, as_attachment=True)
    return jsonify({"error": "Отчёт не найден. Сначала выполните POST /analyze"}), 404


@app.route('/plot')
def get_plot():
    """Отдаёт сгенерированный график"""
    config = load_config()
    file_path = os.path.join(config["paths"]["report_dir"], "risk_analysis.png")

    if os.path.exists(file_path):
        return send_file(file_path, mimetype='image/png')
    return jsonify({"error": "График не найден. Сначала выполните POST /analyze"}), 404


if __name__ == '__main__':
    # debug=True удобен для разработки, но в Docker лучше ставить False
    app.run(host='0.0.0.0', port=5000, debug=True)