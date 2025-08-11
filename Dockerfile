FROM debian:bullseye

# Install dependencies
RUN apt-get update && \
    apt-get install -y build-essential libssl-dev

# Set working directory
WORKDIR /app

# Copy source and assets
COPY src/ ./src/
COPY assets/ ./assets/

# Build the server
RUN gcc src/tcpServer.c -o tcpServer -lssl -lcrypto -pthread

# Expose HTTPS port
EXPOSE 443

# Entrypoint
CMD ["./tcpServer"]
