FROM python:3.10-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p data

# Flask по умолчанию слушает порт 5000
EXPOSE 5000

# Запуск встроенного сервера Flask
CMD ["python", "-m", "flask", "run", "--host=0.0.0.0"]