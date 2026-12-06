# Build context: backend/. One image with Node plus the scanner binaries.
FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY package*.json tsconfig.json ./
RUN npm ci
COPY src ./src
RUN npx tsc

FROM node:22-bookworm-slim
ARG GITLEAKS_VERSION=8.21.2
ARG SEMGREP_VERSION=1.97.0
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates curl python3 python3-pip \
 && curl -fsSL https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz | tar -xz -C /usr/local/bin gitleaks \
 && pip install --no-cache-dir --break-system-packages semgrep==${SEMGREP_VERSION} \
 && rm -rf /var/lib/apt/lists/*
# The versioned release tarball 404s, so take the binary from Trivy's official image.
COPY --from=aquasec/trivy:0.58.2 /usr/local/bin/trivy /usr/local/bin/trivy
ENV TRIVY_CACHE_DIR=/tmp/trivy SEMGREP_USER_HOME=/tmp/semgrep HOME=/tmp
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY --from=build /app/dist ./dist
COPY rules ./rules
COPY worker ./worker
USER node
CMD ["node", "dist/worker.js"]
