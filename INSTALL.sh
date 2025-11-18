#!/bin/bash
# Quick installation script for pg_argon2id
# This script will build and install the extension

set -e

echo "Building pg_argon2id extension..."

# Check if libargon2 is installed
if ! ldconfig -p | grep -q libargon2; then
    echo "ERROR: libargon2 not found. Please install it first:"
    echo "  Ubuntu/Debian: sudo apt-get install libargon2-dev"
    echo "  Fedora/RHEL:   sudo dnf install libargon2-devel"
    exit 1
fi

# Check if pg_config is available
if ! command -v pg_config &> /dev/null; then
    echo "ERROR: pg_config not found. Please install PostgreSQL development files:"
    echo "  Ubuntu/Debian: sudo apt-get install postgresql-server-dev-16"
    exit 1
fi

# Build
echo "Compiling..."
make clean
make

# Install (requires sudo)
echo "Installing (requires sudo)..."
sudo make install

echo ""
echo "✓ Installation successful!"
echo ""
echo "To enable the extension in your database, run:"
echo "  psql -d your_database -c 'CREATE EXTENSION pg_argon2id;'"
echo ""
echo "To run tests:"
echo "  sudo make installcheck"
