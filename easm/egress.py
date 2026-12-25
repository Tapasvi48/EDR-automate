"""Keep scans away from webhook, request-capture, OAST and paste services.

The user's rule (Dec 24, their words): "include the all ultra fast stack for easm like nuclei httpx etc etc just the
interact.sh and other OAST ... any callback should be disabled like it should not invoke even this call". So the
ProjectDiscovery fast stack (nuclei, httpx, tlsx, dnsx, subfinder, katana) is back, and every way a scan could reach an
out-of-band callback service is closed, not just switched off:

1. A tool whose purpose is a callback (the interactsh client / server) or that carries a callback module it cannot be
   kept from using (BBOT, amass's Pastebin source, notify's webhooks) is never run (BANNED_TOOLS below), even when
   installed. The tool lookup and the process runner (procutil.run_bounded) both refuse it.
2. nuclei always runs with -ni (its interactsh client off) and -duc (no update check, no template download), never with
   an interactsh server / token, a template update or a cloud upload (guard_argv refuses those flags at the process
   runner); the oast / interactsh tags are excluded; and every template that names interactsh or any blocked domain is
   deleted from the template tree at image build (strip_templates) and again before a scan when a refresh brought one
   back. Every ProjectDiscovery tool gets -duc, and its environment loses PDCP_API_KEY and gets the cloud upload off
   (tool_env).
3. Anything else in the container resolves one of those names (a redirect a tool follows, a script, a page Chromium
   renders). The images run a local DNS filter (dnsmasq, started by easm/egress-entrypoint.sh) that answers 0.0.0.0
   for every blocked domain and all its sub-domains, and add the exact names to /etc/hosts as a second line.

The list is the user's own (Dec 23) plus the public interactsh servers, the other common OAST hosts and the tools' own
update / telemetry hosts. Setting or environment EASM_EGRESS_BLOCK_EXTRA adds more (comma or whitespace separated)."""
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
# Hosts a scan tool calls home to on its own (not callback services, but nothing a scan needs):
#   zaproxy.org          OWASP ZAP's update check, news and telemetry (cfu. / news. / tel. zaproxy.org); ZAP also runs
#                        with -silent, -notel and callhome.tel.enabled=false (enrich.ZAP_CONFIG)
#   bit.ly               the short links in ZAP's news / help
#   pdtm.sh              ProjectDiscovery's version-check API (api.pdtm.sh/api/v1/tools/<tool>), asked at every start
#                        unless -duc
#   projectdiscovery.io  ProjectDiscovery's cloud: scan-result upload (api. / cloud.), the chaos dataset; never needed
TOOL_CALLHOME = ("zaproxy.org", "bit.ly", "pdtm.sh", "projectdiscovery.io")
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
# Tools that exist to call back, or carry a callback / paste module that no switch reliably keeps off. Refused here as
# well as left out of the images, in case one is on PATH (a console run natively on a laptop):
#   interactsh-*    the OAST client and server themselves
#   bbot            has an interactsh module and uses it in its web modules
#   amass           has a Pastebin data source (resources/scripts/api/pastebin.ads, via psbdmp)
#   theharvester    queries many third-party sources; not vetted, so not used
#   notify          ProjectDiscovery's webhook sender (Slack, Discord, custom webhooks)
CALLBACK_TOOLS = frozenset({"interactsh", "interactsh-client", "interactsh-server", "bbot", "amass", "theharvester",
                            "notify"})
# Not used for other reasons (no callback code, but no place in the pipeline):
#   naabu, rustscan   masscan + nmap are the port engines (the user's choice)
#   pdtm              installs and updates tools at run time; the image pins every version at build
#   chaos             ProjectDiscovery's cloud dataset (needs a key and sends the domain to their cloud)
#   asnmap, mapcidr, cdncheck, uncover, cvemap, vulnx, alterx, shuffledns, proxify, simplehttpserver, urlfinder,
#   tldfinder         replaced earlier (RIPEstat, Python's ipaddress, easm/cdnranges.py) or not part of the pipeline
NOT_USED = frozenset({
    "naabu", "rustscan", "pdtm", "chaos", "chaos-client", "asnmap", "mapcidr", "cdncheck", "uncover", "cvemap", "vulnx",
    "alterx", "shuffledns", "proxify", "simplehttpserver", "urlfinder", "tldfinder",
})
BANNED_TOOLS = CALLBACK_TOOLS | NOT_USED
BANNED_REASON = "not used: can call OAST / webhook / paste services, or has no place in the pipeline"
# The ProjectDiscovery tools the pipeline runs (the user's rule of Dec 24). Each gets -duc and a scrubbed environment.
PD_TOOLS = frozenset({"nuclei", "httpx", "tlsx", "dnsx", "subfinder", "katana"})


def _tool_name(tool):
    name = os.path.basename(str(tool or "")).strip().lower()
    for ext in (".exe", ".sh", ".py", ".pl"):
        if name.endswith(ext):
            name = name[: -len(ext)]
    return name


def banned(tool):
    """True for a tool name or path that must never run."""
    return _tool_name(tool) in BANNED_TOOLS


def banned_reason(tool):
    name = _tool_name(tool)
    if name in CALLBACK_TOOLS:
        return "not used: can call OAST / webhook / paste services"
    if name in ("naabu", "rustscan"):
        return "not used: masscan + nmap are the port engines"
    return "not used: has no place in the pipeline" if name in NOT_USED else ""


# nuclei switches that would reach a callback, an update or ProjectDiscovery's cloud. guard_argv refuses a command that
# carries one, whoever built it.
NUCLEI_FORBIDDEN = frozenset({
    "-iserver", "-interactsh-server", "-itoken", "-interactsh-token", "-interactsh-url",
    "-ut", "-update-templates", "-up", "-update", "-ud", "-update-template-dir",
    "-cloud-upload", "-dashboard", "-pd", "-sid", "-scan-id", "-sname", "-scan-name", "-tid", "-team-id",
    "-pdu", "-dashboard-upload", "-auth",
})
PD_FORBIDDEN = frozenset({"-up", "-update", "-auth", "-pd", "-dashboard", "-dashboard-upload", "-pdu"})


def guard_argv(cmd):
    """The command a scan tool is started with, made safe: a banned tool raises Banned; a ProjectDiscovery tool gets
    -duc (no update check) when it lacks it; nuclei also gets -ni (no interactsh client); a nuclei or PD switch that
    would reach an interactsh server, an update or ProjectDiscovery's cloud raises Banned. Returns the new argv."""
    if not cmd:
        return cmd
    cmd = list(cmd)
    name = _tool_name(cmd[0])
    if name in BANNED_TOOLS:
        raise Banned(f"{name}: {banned_reason(name)}")
    if name not in PD_TOOLS:
        return cmd
    flags = {str(a).split("=", 1)[0].lower() for a in cmd[1:] if str(a).startswith("-")}
    bad = flags & (NUCLEI_FORBIDDEN if name == "nuclei" else PD_FORBIDDEN)
    if bad:
        raise Banned(f"{name} {sorted(bad)[0]}: refused (would reach a callback server, an update or a cloud upload)")
    if not flags & {"-duc", "-disable-update-check"}:
        cmd.insert(1, "-duc")
    if name == "nuclei" and not flags & {"-ni", "-no-interactsh"}:
        cmd.insert(1, "-ni")
    return cmd


def tool_env(env=None):
    """The environment every scan tool starts with: no ProjectDiscovery cloud key (PDCP_*), nuclei's cloud upload off
    (DISABLE_CLOUD_UPLOAD / ENABLE_CLOUD_UPLOAD, read by nuclei's runner), ZAP silent (ZAP_SILENT). Returns a new dict."""
    e = dict(os.environ if env is None else env)
    for k in list(e):
        if k.upper().startswith("PDCP_") or k.upper() in ("ENABLE_CLOUD_UPLOAD", "NUCLEI_SCAN_ID"):
            e.pop(k, None)
    e.update(DISABLE_CLOUD_UPLOAD="true", DISABLE_CLOUD_UPLOAD_WRN="true", ZAP_SILENT="1")
    return e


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


# ------------------------------------------------------------------ nuclei templates that would call out
# A template calls out when it uses interactsh ({{interactsh-url}}, interactsh_protocol / _request / _ip matchers),
# carries the oast / interactsh tag, or names a blocked domain (open-redirect templates send https://oast.me as the
# redirect target; SSRF templates send oast.* hosts). A self-contained template (`self-contained: true`: token-spray,
# credential-stuffing login checks) sends its requests to a fixed third-party host (api.cloudflare.com,
# hub.docker.com ...) instead of the scan target, so it goes too. Every such template is deleted from the tree:
# -ni and -exclude-tags already keep most of them from running, deleting them makes it impossible.
_TPL_TAG_RE = re.compile(r"(?mi)^\s*tags\s*:.*(?<![a-z0-9-])(?:oast|interactsh|token-spray|creds-stuffing)(?![a-z0-9-])")
_TPL_SELF_RE = re.compile(r"(?mi)^self-contained\s*:\s*true\b")
_TPL_WORD_RE = re.compile(r"(?i)interact(?:sh|\.sh)|(?<![a-z0-9-])oast(?:ify)?\.[a-z]")
TEMPLATE_EXT = (".yaml", ".yml", ".json")


def template_calls_out(text, s=None, _dre=None):
    """True when a nuclei template's text names interactsh, the oast / interactsh tags or any blocked domain, or the
    template is self-contained (its requests go to a fixed third-party host, not the target)."""
    text = text or ""
    # %2F%2Foast.pro and oast\.pro (an escaped dot inside a regex) name the host too: percent escapes become a space
    # and escaped dots plain dots before matching
    text = re.sub(r"%[0-9a-fA-F]{2}", " ", text).replace("\\.", ".")
    return bool(_TPL_WORD_RE.search(text) or _TPL_TAG_RE.search(text) or _TPL_SELF_RE.search(text)
                or (_dre or domain_regex(s)).search(text))


def _template_files(root):
    for dirpath, dirnames, files in os.walk(root):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for f in files:
            if f.lower().endswith(TEMPLATE_EXT) and not f.startswith("."):
                yield os.path.join(dirpath, f)


def calling_templates(root, s=None):
    """Paths of the templates under `root` that would call out (see template_calls_out)."""
    dre = domain_regex(s)
    out = []
    for path in _template_files(root):
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            continue
        if template_calls_out(text, _dre=dre):
            out.append(path)
    return out


def strip_templates(root, s=None):
    """Delete every template under `root` that would call out. Returns (deleted, kept) counts. The list of deleted
    templates is written to <root>/.easm-stripped.txt (relative paths), so the count can be shown later."""
    bad = calling_templates(root, s)
    for path in bad:
        try:
            os.remove(path)
        except OSError:
            pass
    left = sum(1 for _ in _template_files(root))
    try:
        prev = []
        rec = os.path.join(root, ".easm-stripped.txt")
        if os.path.exists(rec):
            with open(rec, encoding="utf-8") as fh:
                prev = [x.strip() for x in fh if x.strip()]
        with open(rec, "w", encoding="utf-8") as fh:
            fh.write("\n".join(dict.fromkeys(prev + [os.path.relpath(p, root) for p in bad])) + "\n")
    except OSError:
        pass
    return len(bad), left


def stripped_count(root):
    """How many templates strip_templates has deleted from `root` (0 when it never ran there)."""
    try:
        with open(os.path.join(root, ".easm-stripped.txt"), encoding="utf-8") as fh:
            return sum(1 for x in fh if x.strip())
    except OSError:
        return 0


def _tree_stamp(root):
    """A cheap fingerprint of the template tree: every directory's mtime and file names, without reading the ~11,000
    files (adding, deleting or replacing a template changes it)."""
    import hashlib
    h = hashlib.sha1()
    for dirpath, dirnames, files in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        try:
            h.update(f"{dirpath}\0{os.stat(dirpath).st_mtime_ns}\0".encode())
        except OSError:
            pass
        h.update("\0".join(sorted(f for f in files if not f.startswith("."))).encode("utf-8", "replace"))
    return h.hexdigest()


def ensure_clean_templates(root, s=None):
    """Make sure no template under `root` calls out before a scan uses it. The full check (~10 s) runs only when the
    tree changed since the last one (a template refresh, a copied-in set); the stamp is kept in <root>/.easm-clean.
    Returns how many templates were deleted now."""
    if not root or not os.path.isdir(root):
        return 0
    rec = os.path.join(root, ".easm-clean")
    stamp = _tree_stamp(root)
    try:
        with open(rec, encoding="utf-8") as fh:
            if fh.read().strip() == stamp:
                return 0
    except OSError:
        pass
    n, _left = strip_templates(root, s)
    try:
        with open(rec, "w", encoding="utf-8") as fh:
            fh.write(_tree_stamp(root))
    except OSError:
        pass
    return n


def selftest():
    """The image smoke test's check of the callback guards (exit 1 on any failure)."""
    errs = []
    if not {"-ni", "-duc"} <= set(guard_argv(["nuclei", "-u", "x"])):
        errs.append("nuclei does not get -ni -duc")
    for tool in ("httpx", "tlsx", "dnsx", "subfinder", "katana"):
        if "-duc" not in guard_argv([tool, "-u", "x"]):
            errs.append(f"{tool} does not get -duc")
    for bad in (["nuclei", "-iserver", "x"], ["nuclei", "-itoken", "x"], ["nuclei", "-ut"], ["nuclei", "-cloud-upload"],
                ["interactsh-client"], ["httpx", "-up"]):
        try:
            guard_argv(bad)
            errs.append("not refused: " + " ".join(bad))
        except Banned:
            pass
    env = tool_env({"PDCP_API_KEY": "k", "ENABLE_CLOUD_UPLOAD": "true"})
    if "PDCP_API_KEY" in env or "ENABLE_CLOUD_UPLOAD" in env or env.get("DISABLE_CLOUD_UPLOAD") != "true":
        errs.append("tool environment keeps the ProjectDiscovery cloud")
    for d in ("oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me", "interact.sh", "interactsh.com",
              "pdtm.sh", "projectdiscovery.io", "zaproxy.org"):
        if not is_blocked("x." + d):
            errs.append(f"{d} not blocked")
    for e in errs:
        sys.stdout.write(f"FAIL {e}\n")
    sys.stdout.write("egress selftest: " + ("ok\n" if not errs else f"{len(errs)} failure(s)\n"))
    return 1 if errs else 0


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
    if len(argv) == 2 and argv[0] == "strip-templates":
        n, left = strip_templates(argv[1])
        sys.stdout.write(f"nuclei templates: deleted {n} that call out (interactsh / OAST / blocked domains / "
                         f"self-contained), {left} left\n")
        return 0 if left else 1
    if len(argv) == 2 and argv[0] == "check-templates":
        bad = calling_templates(argv[1])
        for p in bad[:20]:
            sys.stdout.write(f"CALLS OUT: {os.path.relpath(p, argv[1])}\n")
        sys.stdout.write(f"nuclei templates that call out: {len(bad)}\n")
        return 1 if bad else 0
    if argv == ["selftest"]:
        return selftest()
    sys.stderr.write("usage: python -m easm.egress dnsmasq-conf <upstream ...> | hosts | list | strip-templates <dir> | "
                     "check-templates <dir> | selftest\n")
    return 2


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
