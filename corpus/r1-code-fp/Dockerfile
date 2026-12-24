FROM python:3.12-slim AS base
RUN useradd -u 1000 app
USER 1000

FROM base AS final
COPY svc /app
CMD ["python", "-m", "app"]
