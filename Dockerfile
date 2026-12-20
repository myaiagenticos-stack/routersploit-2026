# syntax=docker/dockerfile:1
FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /opt/routersploit

# Install the package (PEP 621 metadata in pyproject.toml) as root into the
# system site-packages, then drop privileges for runtime.
COPY pyproject.toml README.md LICENSE NOTICE.md ./
COPY routersploit ./routersploit
COPY rsf.py ./rsf.py
RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 routersploit \
    && chown -R routersploit:routersploit /opt/routersploit

USER routersploit
WORKDIR /home/routersploit

# Interactive shell by default; override e.g.:
#   docker run --rm routersploit list --json
#   docker run --rm -i routersploit mcp
ENTRYPOINT ["routersploit"]
CMD []
