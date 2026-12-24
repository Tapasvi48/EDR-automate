#!/bin/sh
# Container entrypoint: start the DNS filter, then run the container's command.
#
# An extra layer behind the main rule (no tool that can call an OAST / webhook / paste service is installed or run,
# easm/egress.py): dnsmasq listens on 127.0.0.1, forwards to the resolvers Docker gave this container, and answers
# 0.0.0.0 for every webhook / OAST / paste domain on the user's list and all their sub-domains. /etc/resolv.conf then
# points at it, and the exact names also go in /etc/hosts. EASM_EGRESS_FILTER=0 skips all of it; a failure here never
# stops the container, it only prints why.
if [ "${EASM_EGRESS_FILTER:-1}" != "0" ]; then
  if command -v dnsmasq >/dev/null 2>&1; then
    up=$(awk '$1 == "nameserver" && $2 != "127.0.0.1" && $2 != "::1" {print $2}' /etc/resolv.conf 2>/dev/null | tr '\n' ' ')
    if [ -n "$up" ] && python -m easm.egress dnsmasq-conf $up > /tmp/easm-dnsmasq.conf 2>/dev/null \
       && dnsmasq --conf-file=/tmp/easm-dnsmasq.conf --pid-file=/tmp/easm-dnsmasq.pid; then
      { awk '$1 == "search" || $1 == "options"' /etc/resolv.conf; echo "nameserver 127.0.0.1"; } > /tmp/easm-resolv.conf \
        && cat /tmp/easm-resolv.conf > /etc/resolv.conf \
        && echo "egress filter: dnsmasq on 127.0.0.1 blocks $(python -m easm.egress list | wc -l) webhook / OAST / paste domains (upstream: $up)"
    else
      echo "egress filter: dnsmasq did not start; the domain block falls back to /etc/hosts only"
    fi
  else
    echo "egress filter: dnsmasq not installed; the domain block falls back to /etc/hosts only"
  fi
  if ! grep -q "easm egress block" /etc/hosts 2>/dev/null; then
    { echo "# easm egress block (easm/egress.py)"; python -m easm.egress hosts; } >> /etc/hosts 2>/dev/null \
      || echo "egress filter: /etc/hosts is not writable"
  fi
fi
exec "$@"
