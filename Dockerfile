# syntax=docker/dockerfile:1
FROM python:3.12-alpine

ARG VERSION=2.2.0
LABEL org.opencontainers.image.title="orphandns" \
      org.opencontainers.image.description="Subdomain takeover monitoring and dangling CNAME detection" \
      org.opencontainers.image.source="https://github.com/solohackerzorg/orphandns" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apk add --no-cache ca-certificates \
    && addgroup -S app && adduser -S -G app app

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY orphandns ./orphandns
RUN pip install --no-cache-dir . \
    && rm -rf /app/orphandns /app/pyproject.toml /app/README.md /app/LICENSE

USER app
ENTRYPOINT ["orphandns"]
CMD ["--help"]
