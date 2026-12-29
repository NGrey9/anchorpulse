FROM node:24-alpine

LABEL io.modelcontextprotocol.server.name="io.github.NGrey9/anchorpulse" \
      org.opencontainers.image.title="AnchorPulse MCP Server" \
      org.opencontainers.image.description="Local Solana Anchor IDL inspector, breaking-change diff & 8-rule security stdio MCP server." \
      org.opencontainers.image.url="https://ngrey9.github.io/anchorpulse/" \
      org.opencontainers.image.source="https://github.com/NGrey9/anchorpulse" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY package.json tsconfig.json server.json ./
COPY src ./src
COPY fixtures ./fixtures

RUN addgroup -S anchorpulse && adduser -S anchorpulse -G anchorpulse \
  && chown -R anchorpulse:anchorpulse /app

USER anchorpulse
ENV NODE_ENV=production

CMD ["node", "src/mcp-server.ts"]
