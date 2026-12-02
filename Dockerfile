FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -u 10001 -m app

WORKDIR /app

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=10001:10001 app.py ./
COPY --chown=10001:10001 templates/ ./templates/
COPY --chown=10001:10001 static/ ./static/

ENV PYTHONUNBUFFERED=1

USER 10001

EXPOSE 5000

CMD ["python", "app.py"]
