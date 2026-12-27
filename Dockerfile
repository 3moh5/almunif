FROM dunglas/frankenphp:php8.3
WORKDIR /app
RUN rm -rf /app/public
COPY public/ /app/public/
RUN printf 'post_max_size=32M\nmemory_limit=256M\n' > "$PHP_INI_DIR/conf.d/mall.ini"
CMD ["sh","-c","SERVER_NAME=:${PORT:-8080} exec frankenphp run --config /etc/frankenphp/Caddyfile"]
