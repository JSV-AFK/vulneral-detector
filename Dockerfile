# Etapa 1: compila la interfaz web
FROM node:22-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json* ./
RUN npm install
COPY web/ ./
RUN npm run build

# Etapa 2: servidor Python
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY src ./src
COPY config.json ./
COPY --from=web /web/dist ./web/dist
ENV PYTHONPATH=/app/src MONITOR_DB=/data/monitor.db MONITOR_HOST=0.0.0.0 MONITOR_PORT=8765 MONITOR_WEB=/app/web/dist
VOLUME /data
EXPOSE 8765
CMD ["python", "-m", "monitor", "serve"]
