# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
#
# Perfil AppArmor OPCIONAL (defesa em profundidade contra payloads fileless e
# de escrita em disco). Destino: /etc/apparmor.d/opt.Synapse.app.py
#
# 1. Teste primeiro em modo complain (sem bloquear):
#      sudo apt-get install -y apparmor apparmor-utils
#      sudo cp deploy/apparmor/opt.Synapse.app.py /etc/apparmor.d/
#      sudo aa-complain /etc/apparmor.d/opt.Synapse.app.py
#      sudo systemctl restart synapse-admin   # use o sistema por alguns dias
#      sudo journalctl -k | grep -i apparmor  # veja o que seria negado
# 2. Quando não houver negações legítimas, ative:
#      sudo aa-enforce /etc/apparmor.d/opt.Synapse.app.py
# 3. Para desativar: sudo aa-disable /etc/apparmor.d/opt.Synapse.app.py
#
# Ajuste o caminho do venv e de TICKET_ATTACHMENT_DIR/backup se estiverem fora
# de /opt/Synapse.

#include <tunables/global>

profile synapse-admin /opt/Synapse/.venv/bin/python* flags=(attach_disconnected) {
  #include <abstractions/base>
  #include <abstractions/python>
  #include <abstractions/nameservice>
  #include <abstractions/openssl>
  #include <abstractions/ssl_certs>
  #include <abstractions/bash>
  #include <abstractions/user-tmp>
  #include <abstractions/fonts>

  # Código e dados do aplicativo (escrita só onde o app grava).
  /opt/Synapse/**            r,
  /opt/Synapse/              r,
  /opt/Synapse/logs/         rw,
  /opt/Synapse/logs/**       rw,
  /opt/Synapse/data/         rw,
  /opt/Synapse/data/**       rw,
  /opt/Synapse/tls/**        r,
  /opt/Synapse/*.log         rw,
  /opt/Synapse/.env          r,
  /opt/Synapse/.streamlit/   r,
  /opt/Synapse/.streamlit/** r,

  # Utilitários usados pelo launcher e pelos backups.
  /usr/bin/openssl           ix,
  /usr/bin/pg_dump*          ix,
  /usr/lib/postgresql/*/bin/pg_dump* ix,
  /usr/bin/*                 rix,
  /bin/*                     rix,

  # Rede: apenas inet/tcp/udp (sem raw, packet, netlink genérico).
  network inet  stream,
  network inet  dgram,
  network inet6 stream,
  network inet6 dgram,
  network netlink raw,          # exigido por getaddrinfo/glibc em alguns sistemas

  # Proibido: executar shells interativos, ler chaves SSH do root, /etc/shadow,
  # escrever em /etc, /boot, /home e /root.
  deny /etc/shadow              r,
  deny /etc/gshadow             r,
  deny /home/**                 rw,
  deny /root/**                 rw,
  deny /boot/**                 rw,
  deny /etc/**                  w,
  deny /usr/bin/sh              x,
  deny /usr/bin/dash            x,
  deny /usr/bin/bash            x,
  deny /bin/sh                  x,
  deny /bin/bash                x,
  deny /bin/dash                x,
  deny ptrace                  rw,

  /proc/*/net/**                r,
  /proc/*/fd/                   r,
  /sys/devices/system/cpu/**    r,
  /etc/ld.so.cache              mr,
  /etc/localtime                r,
  /etc/timezone                 r,
  /dev/urandom                  r,
  /dev/random                   r,
  /dev/null                     rw,
}
