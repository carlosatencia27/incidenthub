FROM python:3.12-slim
# Parches de seguridad del sistema base
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 INCIDENTHUB_HOME=/srv \
    INCIDENTHUB_EVIDENCE_DIR=/var/lib/incidenthub/evidence INCIDENTHUB_ANCHORS=/var/lib/incidenthub/anchors/anchors.jsonl
RUN useradd --create-home --uid 10001 app \
 && mkdir -p /run/lab-secrets /var/lib/incidenthub/evidence /var/lib/incidenthub/anchors \
 && chown -R app:app /run/lab-secrets /var/lib/incidenthub
WORKDIR /srv
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir --no-deps .
COPY lab ./lab
USER app
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --retries=5 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health')" || exit 1
CMD ["uvicorn", "incidenthub.api:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
