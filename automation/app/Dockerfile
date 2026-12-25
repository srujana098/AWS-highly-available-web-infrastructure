FROM docker.io/library/httpd:2.4-alpine@sha256:53f4a610db4925afda1d4a41fd34e528961ca1584c86d03539c833984446b964
RUN apk add --no-cache --upgrade busybox=1.38.0-r13 busybox-binsh=1.38.0-r13 ssl_client=1.38.0-r13
RUN sed -i 's/^Listen 80$/Listen 8080/' conf/httpd.conf \
    && printf '\nServerName localhost\nPidFile /tmp/httpd.pid\nServerTokens Prod\nServerSignature Off\n' >> conf/httpd.conf \
    && httpd -t
COPY --chown=0:0 --chmod=0644 index.html /usr/local/apache2/htdocs/index.html
RUN mkdir -p /tmp && chown 65534:65534 /tmp && chmod 1777 /tmp
USER 65534:65534
VOLUME ["/tmp"]
EXPOSE 8080
