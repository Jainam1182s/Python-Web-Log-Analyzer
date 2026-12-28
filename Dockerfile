# Wolfi supplies glibc for the project's manylinux wheels.
FROM cgr.dev/chainguard/wolfi-base@sha256:0832f44406b8c9adac5783a829e2cae1daa7a7f32f56e61135f13151995385fc AS runtime
RUN apk upgrade --no-cache && apk add --no-cache python-3.11 libstdc++ tzdata ca-certificates-bundle

FROM runtime AS build
RUN apk add --no-cache py3.11-pip
COPY requirements.txt /tmp/requirements.txt
RUN python3.11 -m venv --without-pip /opt/venv && \
    python3.11 -m pip --python /opt/venv install --no-cache-dir -r /tmp/requirements.txt && \
    python3.11 -m pip --python /opt/venv check && \
    python3.11 -m pip --python /opt/venv uninstall -y setuptools

FROM runtime
COPY --from=build /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" HOME=/home/analyst PYTHONDONTWRITEBYTECODE=1
WORKDIR /opt/analyzer
# Retain the original numeric identity for existing Docker volumes.
RUN echo 'analyst:x:1000:' >> /etc/group && \
    echo 'analyst:x:1000:1000:Analyst:/home/analyst:/bin/sh' >> /etc/passwd && \
    mkdir -p /home/analyst data && chown 1000:1000 /home/analyst data
COPY console.js worker.js app.webmanifest shield.svg ./
COPY *.py *.html *.css *.yaml sample.log sample.jsonl ./
USER 1000:1000
CMD ["python","-m","streamlit","run","app.py","--server.address=0.0.0.0","--server.port=8501","--server.maxUploadSize=128","--server.headless=true","--browser.gatherUsageStats=false"]
