FROM node:22-alpine

# Install curl for optional GoID login fallback (-4 TLS) + tzdata optional
RUN apk add --no-cache curl && \
    mkdir -p /app /data && \
    chown -R node:node /app /data

WORKDIR /app

COPY --chown=node:node package.json gobiz-client.mjs index.mjs test-connection.mjs login-otp.mjs ./

ENV NODE_ENV=production \
    NODE_OPTIONS="--max-old-space-size=64 --dns-result-order=ipv4first" \
    GOBIZ_SESSION_FILE=/data/gobiz-session.json \
    PORT=3100

USER node

EXPOSE 3100

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 3100) + '/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "index.mjs"]
