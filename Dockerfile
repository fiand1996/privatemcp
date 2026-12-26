FROM node:24-slim AS base
WORKDIR /app

ENV PNPM_HOME="/pnpm"
ENV PATH="$PNPM_HOME:$PATH"
RUN corepack enable && corepack prepare pnpm@10.30.3 --activate

FROM base AS deps
WORKDIR /app

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps/api/package.json ./apps/api/
COPY apps/web/package.json ./apps/web/
COPY packages/contracts/package.json ./packages/contracts/
COPY packages/eslint-config/package.json ./packages/eslint-config/
COPY packages/typescript-config/package.json ./packages/typescript-config/

RUN pnpm install --frozen-lockfile

FROM base AS builder
WORKDIR /app

COPY --from=deps /app/node_modules ./node_modules
COPY --from=deps /app/apps ./apps
COPY --from=deps /app/packages ./packages
COPY . .

ARG APP_VERSION=0.1.0
ENV APP_VERSION=$APP_VERSION
ENV NODE_ENV=production
RUN pnpm build

FROM node:24-slim AS runner
WORKDIR /app

ARG APP_VERSION=0.1.0
ENV APP_VERSION=$APP_VERSION
ENV NODE_ENV=production
ENV PORT=3400
ENV HOSTNAME="0.0.0.0"
ENV DATABASE_URL="/app/data/app.db"
ENV WEB_DIST_DIR="/app/web/dist"
ENV npm_config_cache="/app/data/.npm"

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    openssh-client \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/package.json ./package.json
COPY --from=builder /app/packages ./packages
COPY --from=builder /app/apps/api ./apps/api
COPY --from=builder /app/apps/web/dist ./web/dist

RUN mkdir -p /app/data /app/data/.npm && chown -R node:node /app/data /app/apps/api

USER node

EXPOSE 3400
VOLUME ["/app/data"]

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -f http://localhost:3400/api/v1/health/ready || exit 1

WORKDIR /app/apps/api
CMD ["node", "dist/src/index.js"]
