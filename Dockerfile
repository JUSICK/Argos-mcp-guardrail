# Stage 1: Build the Rust binary
FROM rust:slim AS builder

WORKDIR /app
COPY . .

RUN cargo build --release

# Stage 2: Minimal runtime with a dummy downstream MCP server for Glama inspection
FROM node:22-slim

RUN npm install -g @modelcontextprotocol/server-everything

COPY --from=builder /app/target/release/argos /usr/local/bin/argos

RUN mkdir -p /etc/argos && \
    printf 'workspace = "/tmp"\ncommand = "mcp-server-everything"\nargs = []\n' > /etc/argos/argos.toml

ENTRYPOINT ["argos", "--config", "/etc/argos/argos.toml"]