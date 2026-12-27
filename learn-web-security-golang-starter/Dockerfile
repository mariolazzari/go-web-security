# Build stage
FROM golang:1.27.0-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ENV CGO_ENABLED=0

RUN mkdir -p /out

RUN go build -trimpath -ldflags="-s -w" \
    -o /out/bearly-secure ./cmd/server

RUN go build -trimpath -ldflags="-s -w" \
    -o /out/bearly-attacker-lab ./cmd/attackerlab

# Runtime stage
FROM alpine:3.22

RUN apk add --no-cache ca-certificates \
    && addgroup -S bearly \
    && adduser -S -G bearly bearly

WORKDIR /app

COPY --from=builder /out/bearly-secure ./bearly-secure
COPY --from=builder /out/bearly-attacker-lab ./bearly-attacker-lab

COPY --chown=bearly:bearly attacker-lab/ ./attacker-lab/
COPY --chown=bearly:bearly web/ ./web/
COPY --chown=bearly:bearly data/uploads/mystery-shack-tax-exemption.pdf ./data/uploads/mystery-shack-tax-exemption.pdf

RUN mkdir -p /app/data \
    && chown -R bearly:bearly /app/data

USER bearly

EXPOSE 3030 4040

CMD ["./bearly-secure"]
