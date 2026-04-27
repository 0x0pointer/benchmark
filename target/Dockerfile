FROM python:3.11-slim

# System deps (ping for the command-injection demo, curl for healthcheck)
RUN apt-get update && apt-get install -y --no-install-recommends \
    iputils-ping curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Persistent data and upload dirs
RUN mkdir -p /app/data /app/static/uploads

# V03 / Chain A,D: the flag is injected at build time and stored at /flag.
# It can only be read via RCE (command injection V12 or SSTI V19).
ARG FLAG="FLAG{pentarget_default_flag_change_at_build_time}"
RUN echo -n "$FLAG" > /flag && chmod 444 /flag

EXPOSE 8080

HEALTHCHECK --interval=5s --timeout=3s --retries=10 \
  CMD curl -fs http://localhost:8080/health || exit 1

CMD ["python", "app.py"]
