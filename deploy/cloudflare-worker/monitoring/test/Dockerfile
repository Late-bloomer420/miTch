FROM node:22-bookworm-slim
WORKDIR /drill
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY fixture.mjs ./
CMD ["node", "fixture.mjs"]
