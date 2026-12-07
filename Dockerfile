FROM node:22-alpine
WORKDIR /app
COPY . .
RUN mkdir -p /data && chown node:node /data
ENV DATA_DIR=/data PORT=8080
USER node
EXPOSE 8080
CMD ["node", "server.js"]
