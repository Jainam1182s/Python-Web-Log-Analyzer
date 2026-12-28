FROM python:3.11-slim
WORKDIR /opt/analyzer
COPY requirements.txt .
RUN python -m pip install --no-cache-dir --upgrade pip setuptools wheel && \
    python -m pip install --no-cache-dir -r requirements.txt && \
    useradd --create-home analyst && mkdir data && chown analyst data
COPY console.js worker.js app.webmanifest shield.svg ./
COPY *.py *.html *.css *.yaml sample.log sample.jsonl ./
USER analyst
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["python","-m","streamlit","run","app.py","--server.address=0.0.0.0","--server.port=8501","--server.maxUploadSize=128","--server.headless=true","--browser.gatherUsageStats=false"]
