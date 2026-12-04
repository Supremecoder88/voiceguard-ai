FROM python:3.12.8-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/src VOICEGUARD_DB=/app/data/voiceguard.db
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY src ./src
COPY frontend ./frontend
COPY data ./data
EXPOSE 8000
CMD ["uvicorn", "voiceguard.main:app", "--host", "0.0.0.0", "--port", "8000"]
