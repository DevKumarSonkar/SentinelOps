FROM python:3.12-slim AS runtime-base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/app ./app
COPY backend/migrations ./migrations
COPY backend/alembic.ini ./alembic.ini
USER 10001:10001

# Download and verify release archives in a throwaway stage; build utilities do
# not become part of the runtime worker image.
FROM runtime-base AS scanner-download
ARG GITLEAKS_VERSION=8.30.1
ARG TRIVY_VERSION=0.77.0
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && curl -fsSLO "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    && curl -fsSLO "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_checksums.txt" \
    && grep "gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz$" "gitleaks_${GITLEAKS_VERSION}_checksums.txt" | sha256sum -c - \
    && tar -xzf "gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" -C /usr/local/bin gitleaks \
    && curl -fsSLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
    && curl -fsSLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt" \
    && grep "trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz$" "trivy_${TRIVY_VERSION}_checksums.txt" | sha256sum -c - \
    && tar -xzf "trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" -C /usr/local/bin trivy \
    && rm -f ./*.tar.gz ./*_checksums.txt \
    && rm -rf /var/lib/apt/lists/*

# Keep scanner dependencies out of the smaller API image.
FROM runtime-base AS scanner-worker
ARG SEMGREP_VERSION=1.187.0
USER root
COPY --from=scanner-download /usr/local/bin/gitleaks /usr/local/bin/trivy /usr/local/bin/
RUN pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}" \
    && mkdir -p /home/sentinel \
    && chown 10001:10001 /home/sentinel
ENV HOME=/home/sentinel SEMGREP_SEND_METRICS=off SEMGREP_METRICS_URL=off
USER 10001:10001
CMD ["celery", "-A", "app.tasks:celery_app", "worker", "--loglevel=INFO", "--concurrency=1"]

FROM runtime-base AS api
USER 10001:10001
EXPOSE 8000
CMD ["sh","-c","alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000"]