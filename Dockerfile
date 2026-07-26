FROM python:3.12-slim AS base

LABEL org.opencontainers.image.title="DarkBrute" \
      org.opencontainers.image.description="Defensive credential security validation for authorized infrastructure" \
      org.opencontainers.image.licenses="Authorized-Use"

# Non-root user.
RUN useradd --create-home --uid 10001 darkbrute
WORKDIR /app

# Install runtime deps only.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy the package.
COPY --chown=darkbrute:darkbrute . .
RUN pip install --no-cache-dir -e .

# Volumes for config, snapshots, reports, checkpoints.
RUN mkdir -p /app/config /app/snapshots /app/reports /app/checkpoints \
    && chown -R darkbrute:darkbrute /app
VOLUME ["/app/config", "/app/snapshots", "/app/reports", "/app/checkpoints"]

USER darkbrute
ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["darkbrute"]
CMD ["--help"]
