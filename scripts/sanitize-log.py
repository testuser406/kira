#!/usr/bin/env python3
"""Make a firewall log safe to share: replace users, addresses, MACs, serials and URL queries, keep the structure.

  python3 scripts/sanitize-log.py real.log > safe.log
  python3 scripts/sanitize-log.py real.log --hash-public --keep-domains -o safe.log

Same input value -> same output value, so counts, top lists and timelines still match the original.
Private addresses become 10.x.y.z, users user-N. Public addresses stay unless --hash-public.
Domains stay unless you leave them out with --hash-domains (categories then no longer work).
Always read the result before sending it: free-text fields (message, reason) are blanked, but check anyway.
"""
import argparse, hashlib, ipaddress, re, sys

PAIR = re.compile(r'(\b[A-Za-z_][A-Za-z0-9_]*)=("([^"]*)"|(\S*))')
USER_KEYS = {"user_name", "user", "username", "vpn_user", "src_user", "dst_user", "auth_user"}
IP_KEYS = {"src_ip", "dst_ip", "src_nat_ip", "dst_nat_ip", "ip_address", "client_ip", "server_ip", "remote_ip", "local_ip", "nat_ip"}
MAC_KEYS = {"src_mac", "dst_mac", "mac", "device_mac"}
SERIAL_KEYS = {"device_name", "device_serial_id", "device_id", "serial"}
DOMAIN_KEYS = {"domain", "hostname", "dst_domain", "src_domain"}
TEXT_KEYS = {"message", "reason", "user_agent_text", "email_subject", "sender", "recipient"}
URL_KEYS = {"url", "referer", "request_url"}


class Mapper:
    def __init__(self, salt):
        self.salt, self.users = salt, {}

    def h(self, kind, value, n=6):
        return hashlib.sha256(f"{self.salt}|{kind}|{value}".encode()).hexdigest()[:n]

    def user(self, v):
        return v if not v else self.users.setdefault(v, f"user-{len(self.users) + 1}")

    def ip(self, v, hash_public):
        try:
            a = ipaddress.ip_address(v)
        except ValueError:
            return v
        if a.is_private or hash_public:
            if a.version == 4:
                d = hashlib.sha256(f"{self.salt}|ip|{v}".encode()).digest()
                return f"10.{d[0]}.{d[1]}.{d[2] or 1}"
            return "fd00::" + self.h("ip6", v, 4)
        return v

    def mac(self, v):
        d = hashlib.sha256(f"{self.salt}|mac|{v.lower()}".encode()).digest()
        return "02:" + ":".join(f"{b:02x}" for b in d[:5])

    def domain(self, v):
        return v if not v else self.h("dom", v.lower(), 8) + ".example"


def sanitize_line(line, m, a):
    def fix(match):
        key, raw, quoted, bare = match.group(1), match.group(2), match.group(3), match.group(4)
        value = quoted if quoted is not None else bare
        k = key.lower()
        if k in USER_KEYS: new = m.user(value)
        elif k in IP_KEYS: new = m.ip(value, a.hash_public)
        elif k in MAC_KEYS: new = m.mac(value) if value else value
        elif k in SERIAL_KEYS: new = "X00000" + m.h("dev", value).upper() if value else value
        elif k in DOMAIN_KEYS and a.hash_domains: new = m.domain(value)
        elif k in TEXT_KEYS: new = ""
        elif k in URL_KEYS:
            new = re.sub(r"[?#].*$", "", value)
            if a.hash_domains:
                new = re.sub(r"^(\w+://)?([^/:]+)", lambda u: (u.group(1) or "") + m.domain(u.group(2)), new)
        else: return match.group(0)
        return f'{key}="{new}"' if quoted is not None else f"{key}={new}"
    return PAIR.sub(fix, line)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file")
    ap.add_argument("-o", "--output")
    ap.add_argument("--hash-public", action="store_true", help="also replace public IP addresses")
    ap.add_argument("--hash-domains", action="store_true", help="replace domain names (breaks web categories)")
    ap.add_argument("--salt", default="kira", help="change it so nobody can recompute the mapping")
    a = ap.parse_args()
    m = Mapper(a.salt)
    out = open(a.output, "w", encoding="utf-8") if a.output else sys.stdout
    for line in open(a.file, encoding="utf-8", errors="replace"):
        out.write(line if line.startswith("#") or not line.strip() else sanitize_line(line.rstrip("\n"), m, a) + "\n")


if __name__ == "__main__":
    main()
