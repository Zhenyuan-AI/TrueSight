FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TRUESIGHT_HOST=0.0.0.0 \
    TRUESIGHT_PORT=8890

COPY pyproject.toml README.md ./
COPY truesight ./truesight
RUN pip install --no-cache-dir .

EXPOSE 8890
CMD ["truesight-mcp"]
