FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements-core.txt .
RUN pip install --no-cache-dir -r requirements-core.txt
COPY . .
RUN mkdir -p /app/data /app/artifacts && \
    groupadd --system --gid 10001 app && \
    useradd --system --uid 10001 --gid app --home-dir /home/app app && \
    chown -R app:app /app
USER 10001:10001
EXPOSE 8000
CMD ["sh","/app/docker-entrypoint.sh"]
