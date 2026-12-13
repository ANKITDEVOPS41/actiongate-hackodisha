FROM python:3.12.16-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8080 ACTIONGATE_MODE=demo
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY actiongate/ ./actiongate/
COPY scripts/benchmark.py ./scripts/benchmark.py
COPY examples/policy.json ./examples/policy.json
COPY app.py ./app.py
COPY static/ ./static/
USER 10001:10001
EXPOSE 8080
CMD ["sh", "-c", "exec gunicorn --bind 0.0.0.0:${PORT} --workers 2 --timeout 30 app:application"]
