FROM python:3.12-slim-bookworm

RUN useradd --create-home --shell /usr/sbin/nologin --uid 10001 guardian
WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .

USER guardian
ENV HOST=0.0.0.0
EXPOSE 8000

CMD ["python", "-m", "engineering_guardian"]
