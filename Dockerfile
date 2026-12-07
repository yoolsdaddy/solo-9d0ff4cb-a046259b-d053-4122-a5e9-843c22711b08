FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /srv

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

# FastAPI control plane + Swagger UI
EXPOSE 8000
# HTTPS origin (HTTP/1.1): Alt-Svc bootstrap + fallback upload
EXPOSE 8443/tcp
# HTTP/3 upload endpoint (UDP), advertised through Alt-Svc
EXPOSE 4433/udp

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
