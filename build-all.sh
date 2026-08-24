#!/bin/bash
# build-all.sh - Build both Frontend A and Frontend B for Shadow Vault
# Usage: ./build-all.sh

set -e

echo "=========================================="
echo "  Shadow Vault - Building All Frontends"
echo "=========================================="

# Frontend B (Svelte SPA)
echo ""
echo "[1/2] Building Frontend B (Svelte)..."
cd frontend-b
npm run build
echo "Copying Frontend B to backend..."
rm -rf ../backend/web/static/b/*
cp -r build/* ../backend/web/static/b/
cd ..

# Copy favicon (PNG ONLY) to all required locations
echo ""
echo "[FAVICON] Copying PNG favicon and cleaning up old SVGs..."
cp frontend-b/public/favicon.png backend/web/static/favicon.png      # Frontend-A
cp frontend-b/public/favicon.png backend/web/static/b/favicon.png    # Frontend-B

# Remove any old baked-in SVGs to prevent browser preference issues
rm -f backend/web/static/favicon.svg
rm -f backend/web/static/b/favicon.svg

# Frontend A (No-JS HTML)
echo ""
echo "[2/2] Frontend A CSS is already linked via symlink!"
echo "      (backend/web/static/css/theme.css -> frontend-a/styles/theme.css)"
echo "      Any edits to frontend-a/styles/theme.css are immediately active."

# Done
echo ""
echo "=========================================="
echo "  Build Complete!"
echo "=========================================="
echo ""
echo "Frontend A (No-JS):  http://localhost:8080/a/"
echo "Frontend B (Svelte): http://localhost:8080/b/"
echo ""
echo "To run the backend:"
echo "  cd backend && SHADOW_VAULT_GLOBAL_SALT=\"your-salt\" ./shadow-vault"
