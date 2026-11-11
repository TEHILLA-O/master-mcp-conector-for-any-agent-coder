FROM python:3.12-slim-bookworm

RUN useradd --create-home --shell /usr/sbin/nologin --uid 10001 guardian \
    && pip install --no-cache-dir uv

WORKDIR /app

COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable --no-managed-python --python /usr/local/bin/python \
    && chown -R guardian:guardian /app

ENV PATH="/app/.venv/bin:$PATH" \
    HOST=0.0.0.0 \
    PYTHONUNBUFFERED=1

USER guardian
EXPOSE 8000

CMD ["python", "-m", "engineering_guardian"]
