# Build from the project folder:
#   docker build -f docker/Dockerfile -t phishing-detector .
# Rules only (no API key needed):
#   docker run --rm phishing-detector
# With the LLM (the key is passed at run time, never stored in the image):
#   docker run --rm -e GEMINI_API_KEY=... -e GEMINI_MODEL=gemini-3.5-flash-lite \
#       phishing-detector data/sample/injection_invoice.eml
FROM python:3.11-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --default-timeout=120 --retries 10 -r requirements.txt

COPY src/ src/
COPY tests/ tests/
COPY data/sample/ data/sample/
COPY benchmarks/ benchmarks/

# run as a non-root user
RUN useradd --create-home appuser && chown -R appuser /app
USER appuser

ENTRYPOINT ["python", "src/detector.py"]
CMD ["data/sample/phishing_ptt.eml", "--no-llm"]