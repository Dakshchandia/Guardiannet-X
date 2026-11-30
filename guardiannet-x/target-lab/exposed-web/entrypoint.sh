#!/bin/bash
set -e

# Start nginx
nginx -g "daemon off;" &

# Start Flask app
cd /app
exec gunicorn --bind 127.0.0.1:5000 --workers 2 --timeout 60 app:app
