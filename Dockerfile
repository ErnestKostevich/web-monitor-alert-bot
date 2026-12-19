FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py ./
COPY bot ./bot

RUN mkdir -p /app/data && useradd -m -u 10001 botuser && chown -R botuser:botuser /app
USER botuser

CMD ["python", "main.py"]
