"""Keep scans away from webhook, request-capture, OAST and paste services.

The user's rule (Dec 2026): nothing a scan does may reach a callback or paste service - interact.sh and the other
interactsh / OAST servers, request bins and webhook relays, paste sites. A scan could reach them in three ways, and each is
closed here:

1. A tool that is able to call such a service is not used at all (BANNED_TOOLS below): nuclei, BBOT, amass, the
   interactsh client, theHarvester. They are left out of the images and refused here.
2. No ProjectDiscovery tool is used either (the user's choice): each was replaced by an established tool from
   elsewhere with no callback code, or dropped where none exists.
3. Anything else in the container resolves one of those names (a redirect a tool follows, a script, a page Chromium
   renders). The images run a local DNS filter (dnsmasq, started by easm/egress-entrypoint.sh) that answers 0.0.0.0
   for every blocked domain and all its sub-domains, and add the exact names to /etc/hosts as a second line.

The list is the user's own (Dec 23) plus the public interactsh servers and the other common OAST hosts. Setting or
environment EASM_EGRESS_BLOCK_EXTRA adds more (comma or whitespace separated)."""
import os
import re
import sys

# The user's list (webhook / HTTP callback / OAST services and paste / text hosting), as they gave it.
USER_LIST = (
    "webhook-test.com", "webhookrelay.com", "webhook.cool", "hookbin.com", "requestbin.com", "requestbin.net",
    "requestcatcher.com", "requestinspector.com", "requestrepo.com", "pipedream.com", "hookdeck.com", "mockbin.io",
    "smee.io", "webhooks.sh", "postb.in", "ptsv3.com", "backend.devtoollab.com", "interact.sh", "dnslog.link",
    "pastebin.com", "paste.ee", "paste.c-net.org", "dpaste.org",
)
# The default interactsh servers (oast.pro ... oast.me), interactsh's own domains, and the other OAST /
# request-capture hosts in common use. Same reason as the list above.
OAST_SERVERS = (
    "oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me", "interactsh.com",
    "oastify.com", "burpcollaborator.net", "dnslog.cn", "ceye.io", "pipedream.net", "requestbin.org", "mockbin.org",
    "webhook.site", "beeceptor.com", "ptsv2.com", "dpaste.com", "canarytokens.com",
    "odiss.eu",   # the default BOAST server of ZAP's OAST add-on (the add-on itself is deleted from the image)
)
# Hosts a scan tool calls home to on its own (not callback services, but nothing a scan needs): OWASP ZAP's update
# checks, news and telemetry (cfu. / news. / telemetry. zaproxy.org). ZAP runs with -silent and its call-home add-on is
# deleted from the image; this is the third line.
TOOL_CALLHOME = ("zaproxy.org",)
DOMAINS = tuple(dict.fromkeys(USER_LIST + OAST_SERVERS + TOOL_CALLHOME))


def domains(s=None):
    """Every blocked domain (each covers its sub-domains too): the built-in list plus the extras from the setting
    `egress_block_extra` and the environment variable EASM_EGRESS_BLOCK_EXTRA."""
    extra = " ".join([str((s or {}).get("egress_block_extra") or ""), os.environ.get("EASM_EGRESS_BLOCK_EXTRA", "")])
    more = [d.strip().lower().strip(".") for d in re.split(r"[\s,;]+", extra) if d.strip()]
    more = [d for d in more if re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", d)]
    return tuple(dict.fromkeys(DOMAINS + tuple(more)))


def domain_regex(s=None):
    """A regex that matches any blocked domain or a sub-domain of one, as a whole host name."""
    alts = "|".join(re.escape(d) for d in sorted(domains(s), key=len, reverse=True))
    return re.compile(r"(?<![a-z0-9-])(?:[a-z0-9-]+\.)*(?:" + alts + r")(?![a-z0-9-])", re.I)


def is_blocked(host, s=None):
    host = (host or "").strip().lower().strip(".")
    return any(host == d or host.endswith("." + d) for d in domains(s))


# ------------------------------------------------------------------ tools that are never run
# Tools that CAN call an OAST / interactsh, webhook or paste service, whatever their switches say. The user's rule is
# that such a tool is not used at all (Dec 23), so they are not in the images and are refused here as well, in case
# one is on PATH (a console run natively on a laptop):
#   nuclei          carries an interactsh client (oast.pro / oast.live ...) and ~110 templates that send interact.sh /
#                   oast.* as redirect, SSRF and e-mail payloads
#   interactsh-*    the OAST client and server themselves
#   bbot            has an interactsh module and uses it in its web modules
#   amass           has a Pastebin data source (resources/scripts/api/pastebin.ads, via psbdmp)
#   theharvester    queries many third-party sources; not vetted, so not used
CALLBACK_TOOLS = frozenset({"nuclei", "interactsh", "interactsh-client", "interactsh-server", "bbot", "amass",
                            "theharvester"})
# The user also asked (Dec 23) for every ProjectDiscovery tool to be replaced by an established tool from elsewhere:
#   naabu → masscan + nmap · httpx → curl + whatweb (+ Chromium for screenshots) · tlsx → openssl + sslscan
#   dnsx → dig · subfinder → assetfinder · katana → hakrawler · mapcidr → Python's ipaddress · asnmap → RIPEstat
#   cdncheck → easm/cdnranges.py (the providers' published IP range lists) · nuclei → no stand-in (easm/docs/laptop-scanner.md)
# Added later, none able to call back: findomain (passive sub-domains), gospider (crawler), xnLinkFinder (endpoints)
PROJECTDISCOVERY = frozenset({
    "nuclei", "subfinder", "httpx", "httpx-toolkit", "dnsx", "naabu", "katana", "tlsx", "asnmap", "mapcidr",
    "cdncheck", "uncover", "notify", "alterx", "shuffledns", "pdtm", "chaos", "chaos-client", "cvemap", "vulnx",
    "urlfinder", "proxify", "simplehttpserver", "tldfinder",
})
BANNED_TOOLS = CALLBACK_TOOLS | PROJECTDISCOVERY
BANNED_REASON = "not used: a ProjectDiscovery tool or one that can call OAST / webhook / paste services"


def banned(tool):
    """True for a tool name or path that must never run."""
    name = os.path.basename(str(tool or "")).strip().lower()
    for ext in (".exe", ".sh", ".py", ".pl"):
        if name.endswith(ext):
            name = name[: -len(ext)]
    return name in BANNED_TOOLS


class Banned(OSError):
    """Raised instead of starting a banned tool, so callers treat it like a missing binary."""


# ------------------------------------------------------------------ the container's DNS filter (dnsmasq)
def dnsmasq_conf(upstreams, s=None):
    """dnsmasq configuration: listen on 127.0.0.1, forward to the container's own upstream resolvers, and answer
    0.0.0.0 / :: for every blocked domain and all its sub-domains."""
    lines = ["# written by easm/egress.py - see that file", "no-resolv", "listen-address=127.0.0.1", "bind-interfaces",
             "port=53", "cache-size=2000", "domain-needed"]
    for u in upstreams:
        u = u.strip()
        if u and u not in ("127.0.0.1", "::1"):
            lines.append(f"server={u}")
    for d in domains(s):
        lines.append(f"address=/{d}/0.0.0.0")
        lines.append(f"address=/{d}/::")
    return "\n".join(lines) + "\n"


def hosts_lines(s=None):
    """/etc/hosts lines that point each blocked domain (and its www.) at 0.0.0.0: the second line of defence for a
    tool that reads /etc/hosts but asks its own DNS servers."""
    out = []
    for d in domains(s):
        out.append(f"0.0.0.0 {d} www.{d}")
    return "\n".join(out) + "\n"


def _main(argv):
    if len(argv) >= 1 and argv[0] == "dnsmasq-conf":
        sys.stdout.write(dnsmasq_conf(argv[1:]))
        return 0
    if len(argv) >= 1 and argv[0] == "hosts":
        sys.stdout.write(hosts_lines())
        return 0
    if len(argv) >= 1 and argv[0] == "list":
        sys.stdout.write("\n".join(domains()) + "\n")
        return 0
    sys.stderr.write("usage: python -m easm.egress dnsmasq-conf <upstream ...> | hosts | list\n")
    return 2


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
