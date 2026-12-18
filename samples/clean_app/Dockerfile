FROM python:3.12.8-slim

RUN groupadd -g 10001 appuser && useradd -u 10001 -g appuser -m appuser
WORKDIR /app
USER appuser
CMD ["python", "-m", "http.server", "8080"]
