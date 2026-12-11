# syntax=docker/dockerfile:1
# One image for all METRAS backend services; the service is chosen at run time (serve.py <service>).
# Build from the repository root:
#   docker build -f infra/docker/backend.Dockerfile -t metras-backend:1.0.0 .
# Behind a TLS-intercepting proxy, pass its CA as a build secret (never stored in a layer):
#   --secret id=extra_ca,src=/path/to/ca.pem
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1

COPY requirements.lock /opt/metras/requirements.lock
RUN --mount=type=secret,id=extra_ca,required=false \
    set -eu; \
    if [ -s /run/secrets/extra_ca ]; then export PIP_CERT=/run/secrets/extra_ca; fi; \
    pip install --no-compile -r /opt/metras/requirements.lock; \
    pip uninstall -y pip setuptools wheel >/dev/null 2>&1 || true

COPY services /opt/metras/services
COPY ml/artifacts /opt/metras/ml/artifacts
COPY ml/evaluate/results /opt/metras/ml/evaluate/results
COPY ml/model_cards /opt/metras/ml/model_cards
COPY scripts/stack.py scripts/smtp_sandbox.py /opt/metras/scripts/
COPY infra/docker/serve.py infra/docker/provision.py /opt/metras/infra/docker/

# No named account: a numeric, non-root UID/GID with no shell and no home; code is read-only to it.
RUN chmod -R a-w /opt/metras && mkdir -p /var/lib/metras && chown 10473:10473 /var/lib/metras && chmod 0700 /var/lib/metras
USER 10473:10473
WORKDIR /opt/metras
ENV MTR_STATE_DIR=/var/lib/metras HOME=/var/lib/metras
EXPOSE 8000
ENTRYPOINT ["python", "/opt/metras/infra/docker/serve.py"]
