# Vellum demo server. Synthetic data only; the database is seeded inside the container on first start.
FROM node:24-slim
RUN mkdir /app && chown node /app
USER node
WORKDIR /app
COPY --chown=node package.json package-lock.json ./
RUN npm ci --omit=dev
COPY --chown=node server ./server
COPY --chown=node web ./web
# Inside the container the server must listen on every interface to be reachable through the published port.
# compose.yaml publishes that port on the host's loopback only, and the Host header check stays on.
ENV BIND=0.0.0.0
EXPOSE 3000
CMD ["node", "server/main.ts"]
