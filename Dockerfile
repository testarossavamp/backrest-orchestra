FROM golang:1.27.3-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /portal ./cmd/portal && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /agent ./cmd/agent
FROM alpine:3.23
RUN apk add --no-cache ca-certificates tzdata && addgroup -g 10001 orchestra && adduser -D -u 10001 -G orchestra orchestra
COPY --from=build /portal /usr/local/bin/orchestra-portal
COPY --from=build /agent /usr/local/bin/orchestra-agent
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/orchestra-portal"]
