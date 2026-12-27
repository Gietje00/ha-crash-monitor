FROM python:3.13-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends systemd smartmontools tzdata && busctl --version && smartctl --version && rm -rf /var/lib/apt/lists/*
ARG BUILD_ARCH=amd64
LABEL io.hass.arch="${BUILD_ARCH}" io.hass.name="HA Crash Monitor" io.hass.description="Local host monitoring and diagnostic ZIP export" io.hass.type="addon" io.hass.version="0.5.1"
WORKDIR /app
COPY recovery.py memory_info.py watch.py witness.py smart.py trends.py analysis.py logbook.py reporting.py diagnostics.py advanced.py monitor.py dashboard.html dashboard.js bundle.js dashboard.css ./
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
EXPOSE 8099
ENTRYPOINT ["python", "/app/monitor.py"]
