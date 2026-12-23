FROM node:22-bookworm-slim AS console
WORKDIR /ui
COPY apps/web-console/package.json apps/web-console/package-lock.json ./
RUN npm ci
COPY apps/web-console/ ./
RUN npm run build

FROM python:3.13-slim-bookworm
WORKDIR /srv
COPY apps/management-api/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --system --no-create-home esp
COPY apps/management-api/app ./app
COPY --from=console /ui/dist ./console
ENV ESP_CONSOLE_DIR=/srv/console
USER esp
EXPOSE 8000
CMD ["sh", "-c", "exec python -m uvicorn app.main:create_app --factory --host 0.0.0.0 --port \"${PORT:-8000}\""]
