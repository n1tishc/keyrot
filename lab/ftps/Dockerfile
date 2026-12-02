# keyrot lab: FTPS vendor (explicit FTPS, mutual TLS) - vsftpd on Alpine.
FROM alpine:3.22
RUN apk add --no-cache vsftpd openssl busybox-extras \
 && adduser -D -h /home/svc_edt -s /sbin/nologin svc_edt \
 && mkdir -p /home/svc_edt/upload /var/lib/vendor \
 && chown svc_edt:svc_edt /home/svc_edt/upload
COPY vsftpd.conf /etc/vsftpd/vsftpd.conf
COPY entrypoint.sh /entrypoint.sh
EXPOSE 21 21000-21009
ENTRYPOINT ["/entrypoint.sh"]
