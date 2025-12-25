# Build stage
FROM golang:1.21-alpine AS builder

RUN apk add --no-cache gcc musl-dev

WORKDIR /app

# Copy source code first (for go mod tidy)
COPY . .

# Generate go.sum and download dependencies
RUN go mod tidy && go mod download

# Build the application
RUN CGO_ENABLED=1 GOOS=linux go build -a -ldflags '-linkmode external -extldflags "-static"' -o server-monitor ./cmd/monitor

# Runtime stage
FROM alpine:3.19

RUN apk add --no-cache \
    ca-certificates \
    tzdata \
    tcpdump \
    curl \
    procps \
    iproute2

WORKDIR /app

# Copy binary from builder
COPY --from=builder /app/server-monitor .

# Create data directory
RUN mkdir -p /app/data/exports

# Set timezone
ENV TZ=Asia/Shanghai

EXPOSE 8080

CMD ["./server-monitor"]
