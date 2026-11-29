#!/bin/sh
set -eu
install -d -m 0755 /etc/pgtls
install -m 0644 /pg/conf/db-client.pem /etc/pgtls/ca.pem
install -m 0644 /pg/conf/pg_hba.conf /etc/pgtls/pg_hba.conf
install -m 0644 /pg/certs/pg.pem /etc/pgtls/server.crt
install -m 0600 -o postgres -g postgres /pg/certs/pg.key /etc/pgtls/server.key
exec docker-entrypoint.sh postgres \
  -c listen_addresses='*' \
  -c ssl=on \
  -c ssl_min_protocol_version=TLSv1.2 \
  -c ssl_cert_file=/etc/pgtls/server.crt \
  -c ssl_key_file=/etc/pgtls/server.key \
  -c ssl_ca_file=/etc/pgtls/ca.pem \
  -c hba_file=/etc/pgtls/pg_hba.conf \
  -c log_connections=on \
  -c log_disconnections=on \
  -c log_line_prefix='%m [%p] %q%u@%d %h '
