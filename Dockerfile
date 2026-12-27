FROM dunglas/frankenphp:php8.3
COPY public/ /srv/mall/
RUN printf 'post_max_size=32M\nmemory_limit=256M\n' > "$PHP_INI_DIR/conf.d/mall.ini"
CMD ["sh","-c","exec frankenphp php-server --root /srv/mall --listen :${PORT:-8080}"]
