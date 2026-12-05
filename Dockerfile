# The triage web app and API, built from this checkout:
#   docker build -t incident-triage-engine . && docker run --rm -p 7860:7860 incident-triage-engine
# Then open http://localhost:7860. With no GEMINI_API_KEY it runs the offline engine.
FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.13.0 /uv /bin/uv

# Run as an unprivileged user (id 1000), never as root. The app directory is created here, owned by
# that user, because the classic (non-BuildKit) builder creates a WORKDIR as root.
RUN useradd --create-home --uid 1000 user && install -d -o user -g user /home/user/app
USER user
ENV HOME=/home/user \
    PATH=/home/user/app/.venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_NO_CACHE=1 \
    UV_PYTHON_DOWNLOADS=0
WORKDIR /home/user/app

# Dependencies first (cached layer), then the package, then the data it reads at runtime.
COPY --chown=user pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project
COPY --chown=user src ./src
RUN uv sync --locked --no-dev
COPY --chown=user runbooks ./runbooks
COPY --chown=user samples ./samples
COPY --chown=user schema ./schema
COPY --chown=user web ./web

EXPOSE 7860
# Proxy headers are trusted only from private and loopback addresses. uvicorn then reads
# X-Forwarded-For right to left and takes the first public address: the real client, which the
# per-client rate limit keys on. A client cannot spoof it by sending its own X-Forwarded-For.
CMD ["uvicorn", "triage.api:create_app", "--factory", "--host", "0.0.0.0", "--port", "7860", \
     "--proxy-headers", "--forwarded-allow-ips", "127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fc00::/7"]
