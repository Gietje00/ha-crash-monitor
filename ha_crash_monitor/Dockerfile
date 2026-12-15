FROM python:3.13-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends systemd smartmontools && rm -rf /var/lib/apt/lists/*
ARG BUILD_ARCH=amd64
LABEL io.hass.arch="${BUILD_ARCH}" io.hass.name="HA Crash Monitor" io.hass.description="Host and FFmpeg diagnostics" io.hass.type="addon" io.hass.version="0.3.0"
WORKDIR /app
COPY diagnostics.py advanced.py monitor.py dashboard.html dashboard.js dashboard.css ./
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
EXPOSE 8099
ENTRYPOINT ["python", "/app/monitor.py"]
