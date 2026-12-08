FROM python:3.14-slim

WORKDIR /app

RUN pip install --no-cache-dir \
    python-gvm \
    fastapi \
    uvicorn \
    apscheduler

COPY app.py /app/app.py

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8081"]
