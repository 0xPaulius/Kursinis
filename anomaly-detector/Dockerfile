FROM python:3.12-slim AS runtime

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY *.py ./
CMD ["python", "-u", "detector.py"]

FROM runtime AS eval
# Offline vertinimas: docker compose --profile eval run --rm evaluator <komanda>
COPY requirements-eval.txt .
RUN pip install --no-cache-dir -r requirements-eval.txt
COPY evaluation ./evaluation
ENTRYPOINT ["python", "-m", "evaluation"]

# Nenurodžius etapo paleidžiamas detektorius.
FROM runtime
