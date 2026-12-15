# Base image: exact tag published on or before 2026-12-01 (Node per .nvmrc), pinned by digest.
FROM node:26.14.0-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c AS build
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY . .
# Next bakes the /api/v1 rewrite destination into the build, so the API address is a build arg.
ARG TERVON_API_URL=http://api:8000
ENV TERVON_API_URL=$TERVON_API_URL
RUN npm run build

FROM node:26.14.0-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 HOSTNAME=0.0.0.0 PORT=3000
COPY --from=build --chown=root:root /app/.next/standalone ./
COPY --from=build --chown=root:root /app/.next/static ./.next/static
# The image's built-in unprivileged user; the app files stay root-owned and read-only to it.
USER node
EXPOSE 3000
CMD ["node", "server.js"]
