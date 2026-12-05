FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt && useradd --create-home --uid 10001 dmo
COPY --chown=dmo:dmo . /app
USER dmo
EXPOSE 8010
CMD ["gunicorn","config.wsgi:application","--bind","0.0.0.0:8010","--workers","3","--timeout","90"]
