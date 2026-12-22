FROM python:3.12-alpine3.23

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY app/requirements.txt ./app/requirements.txt
RUN apk upgrade --no-cache \
    && python -m pip install --no-cache-dir "pip==26.2.0" \
    && python -m pip install --no-cache-dir -r app/requirements.txt \
    && python -m pip uninstall -y pip setuptools wheel \
    && rm -rf /usr/local/lib/python3.12/ensurepip \
    && rm -f /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.12 \
    && addgroup -S app \
    && adduser -S -D -H -G app app \
    && mkdir -p /app/instance \
    && chown -R app:app /app

COPY --chown=app:app app ./app

USER app

EXPOSE 8000

CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", "--access-logfile", "-", "--error-logfile", "-", "app:create_app()"]