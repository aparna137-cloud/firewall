FROM golang:alpine AS builder

RUN apk add --no-cache git ca-certificates
ENV GOTOOLCHAIN=auto

WORKDIR /src
COPY . .
RUN go get github.com/corazawaf/coraza-coreruleset/crs/v4@latest \
    github.com/corazawaf/coraza/v3@latest \
    github.com/redis/go-redis/v9@latest && \
    go mod tidy && \
    CGO_ENABLED=0 GOOS=linux go build -o /out/sentinel-gateway ./cmd/gateway

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=builder /out/sentinel-gateway /app/sentinel-gateway
COPY rules /app/rules

EXPOSE 8080
ENTRYPOINT ["/app/sentinel-gateway"]
