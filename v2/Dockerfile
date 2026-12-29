FROM node:24-bookworm-slim
WORKDIR /srv/verity
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && npm cache clean --force
COPY lib/ ./lib/
COPY server.mjs verify-worker.mjs ./
USER node
ENV NODE_ENV=production HOST=0.0.0.0 PORT=8080
EXPOSE 8080
CMD ["node","server.mjs"]
