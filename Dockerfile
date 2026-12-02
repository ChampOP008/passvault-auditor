FROM node:22-alpine AS web-builder
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM python:3.12-slim AS runtime
WORKDIR /opt/passvault
COPY --from=web-builder /app/dist ./dist
COPY engine ./engine
COPY tests ./tests
COPY scripts ./scripts
COPY pyproject.toml ./

ENTRYPOINT ["python3", "-m", "engine.passvault"]
CMD ["--help"]
