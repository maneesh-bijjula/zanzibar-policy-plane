FROM node:22-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.27-alpine AS go
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/zpp-server ./cmd/server

FROM alpine:3.21
RUN adduser -D -H -u 10001 zpp && mkdir -p /data && chown zpp:zpp /data
COPY --from=go /out/zpp-server /usr/local/bin/zpp-server
COPY --from=web /web/dist /app/web/dist
USER zpp
WORKDIR /app
ENV ZPP_PORT=8090
ENV DATABASE_URL=sqlite:///data/zpp.db
EXPOSE 8090
ENTRYPOINT ["/usr/local/bin/zpp-server"]
