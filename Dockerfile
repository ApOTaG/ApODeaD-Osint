# syntax=docker/dockerfile:1
FROM node:22-bookworm-slim AS deps
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ && rm -rf /var/lib/apt/lists/*
COPY package.json package-lock.json ./
RUN npm ci

FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
# @fix Q1-15 | author: fixer-01 The image runs the standalone server bundle; plain builds keep `next start`.
ENV NEXT_TELEMETRY_DISABLED=1 NEXT_OUTPUT=standalone
RUN npm run build

FROM node:22-bookworm-slim AS run
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0 DATABASE_PATH=/data/apodead.db
RUN useradd --system --uid 1001 apodead && mkdir -p /data && chown apodead /data
COPY --from=build --chown=apodead /app/.next/standalone ./
COPY --from=build --chown=apodead /app/.next/static ./.next/static
COPY --from=build --chown=apodead /app/public ./public
COPY --from=build --chown=apodead /app/fixtures/demo ./fixtures/demo
USER apodead
VOLUME ["/data"]
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD node -e "fetch('http://127.0.0.1:3000/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "server.js"]
