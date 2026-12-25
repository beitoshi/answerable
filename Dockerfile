FROM node:22-alpine AS builder
WORKDIR /app
COPY package.json ./
COPY scripts/build-npm.ts ./scripts/build-npm.ts
COPY src ./src
RUN node scripts/build-npm.ts

FROM node:22-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production
ENV ANSWERABLE_DISABLE_CLOUD_LLM=1

COPY package.json ./
COPY bin ./bin
COPY --from=builder /app/dist ./dist
COPY rules ./rules
COPY web ./web
COPY assets ./assets

RUN mkdir -p /data && chown -R node:node /data /app
USER node

EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8443/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "bin/answerable.js", "server", "--host", "0.0.0.0", "--port", "8443", "--data-dir", "/data"]
