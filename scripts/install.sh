#!/bin/bash

set -e

echo "=================================================="
echo "  Server Monitor Installation Script"
echo "=================================================="

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo "Please run as root (sudo)"
    exit 1
fi

# Check if Docker is installed
if ! command -v docker &> /dev/null; then
    echo "Docker is not installed. Installing..."
    curl -fsSL https://get.docker.com | sh
fi

# Check if Docker Compose is installed
if ! command -v docker-compose &> /dev/null; then
    echo "Docker Compose is not installed. Installing..."
    curl -L "https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m)" -o /usr/local/bin/docker-compose
    chmod +x /usr/local/bin/docker-compose
fi

# Create installation directory
INSTALL_DIR="/opt/server-monitor"
mkdir -p "$INSTALL_DIR"
cd "$INSTALL_DIR"

echo ""
echo "Configuring environment..."
echo ""

# Create .env file if it doesn't exist
if [ ! -f .env ]; then
    cat > .env << 'EOF'
# Telegram alerts (optional)
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=

# AI analysis via newapi (optional)
NEWAPI_URL=
NEWAPI_KEY=
AI_MODEL=claude-3-sonnet

# Proxy configuration
PROXY_TYPE=nginx
PROXY_LOG_PATH=/var/log/nginx

# Monitor settings
CHECK_INTERVAL=30s
TCP_SUCCESS_THRESHOLD=0.9
LOG_STALE_SECONDS=30
ALERT_COOLDOWN=300s

# Web interface
WEB_PORT=8080
WEB_USERNAME=admin
WEB_PASSWORD=changeme
SESSION_EXPIRE=24h
EOF

    echo "Created .env file. Please edit it with your settings:"
    echo "  nano $INSTALL_DIR/.env"
    echo ""
fi

# Copy application files
echo "Copying application files..."

# Build and start
echo ""
echo "Building and starting the monitor..."
docker-compose up -d --build

echo ""
echo "=================================================="
echo "  Installation Complete!"
echo "=================================================="
echo ""
echo "Web interface: http://localhost:8080"
echo "Default login: admin / changeme"
echo ""
echo "Configuration file: $INSTALL_DIR/.env"
echo "Data directory: $INSTALL_DIR/data"
echo ""
echo "Commands:"
echo "  docker-compose logs -f     # View logs"
echo "  docker-compose restart     # Restart service"
echo "  docker-compose down        # Stop service"
echo ""
