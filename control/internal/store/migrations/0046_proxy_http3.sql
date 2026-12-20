-- HTTP/3 (QUIC) per proxy host: off for every host, existing or new. While no enabled
-- host with a certificate has it on, the gateway opens no UDP socket and renders the
-- same configuration as before. Older versions ignore the column after a downgrade.
ALTER TABLE proxy_hosts ADD COLUMN http3 INTEGER NOT NULL DEFAULT 0;
