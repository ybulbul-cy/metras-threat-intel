# syntax=docker/dockerfile:1
# METRAS web app (Next.js). Build context is frontend/; METRAS_GATEWAY_URL is the in-cluster gateway address.
FROM mirror.gcr.io/library/node:22-alpine AS build
WORKDIR /src
ENV NEXT_TELEMETRY_DISABLED=1
COPY package.json package-lock.json ./
RUN --mount=type=secret,id=extra_ca,required=false \
    set -eu; if [ -s /run/secrets/extra_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/extra_ca; fi; \
    npm ci --no-audit --no-fund --ignore-scripts
COPY . .
ARG METRAS_GATEWAY_URL=http://gateway:8000
RUN METRAS_GATEWAY_URL=$METRAS_GATEWAY_URL npm run build && npm prune --omit=dev --no-audit --no-fund

FROM mirror.gcr.io/library/node:22-alpine
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1
WORKDIR /app
COPY --from=build /src/package.json ./
COPY --from=build /src/node_modules ./node_modules
COPY --from=build /src/.next ./.next
COPY --from=build /src/next.config.mjs ./
# Numeric non-root UID with no named account; the build cache path is a tmpfs at run time.
RUN mkdir -p /app/.next/cache && chown -R 10475:10475 /app/.next/cache
USER 10475:10475
EXPOSE 3000
CMD ["node", "node_modules/next/dist/bin/next", "start", "-H", "0.0.0.0", "-p", "3000"]
