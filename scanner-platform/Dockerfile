FROM golang:1.26.1-alpine

RUN apk add --no-cache \
    git \
    gcc \
    g++ \
    musl-dev \
    libpcap-dev \
    make \
    pkgconfig \
    libstdc++ \
    docker-cli   # used by the orchestrator to create/destroy per-scan containers

WORKDIR /app

RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
RUN go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
RUN go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
RUN go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
RUN go install -v github.com/projectdiscovery/tlsx/cmd/tlsx@latest

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN go build -o /usr/local/bin/scan-once ./cmd/scan-once && \
    go build -o /usr/local/bin/orchestrator ./cmd/orchestrator