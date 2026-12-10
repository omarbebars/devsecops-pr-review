FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 SEMGREP_RULES=/opt/semgrep-rules/python
WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes --no-deps -r requirements.lock
COPY scripts/ scripts/
RUN python scripts/fetch_semgrep_rules.py /opt/semgrep-rules
COPY src/ src/
COPY tests/ tests/
COPY pyproject.toml .
RUN useradd -m app
USER app
CMD ["python", "-m", "src.cli", "--help"]
