#!/usr/bin/env python3
"""Authorized port + service/version scan and report tool.
Use ONLY on systems you own or have explicit written permission to test.
This tool only gathers information; it does not exploit anything."""
import socket, sys, datetime, ipaddress
from concurrent.futures import ThreadPoolExecutor

COMMON = {21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",
          110:"POP3",143:"IMAP",443:"HTTPS",445:"SMB",3306:"MySQL",
          3389:"RDP",5432:"PostgreSQL",8080:"HTTP-Alt",8443:"HTTPS-Alt"}

OLD_HINTS = {
    "FTP": ["vsftpd 2.3.4", "ProFTPD 1.3.3"],
    "SSH": ["OpenSSH 4.", "OpenSSH 5.", "OpenSSH 6.6"],
    "HTTP": ["Apache/2.2", "Apache/2.0", "nginx/1.0", "IIS/6.0"],
    "SMB": ["Samba 3.", "SMBv1"],
}

def resolve(target):
    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        return socket.gethostbyname(target)

def grab_banner(ip, port, timeout=1.5):
    try:
        s = socket.socket()
        s.settimeout(timeout)
        s.connect((ip, port))
        try:
            s.send(b"HEAD / HTTP/1.0\r\n\r\n")
        except Exception:
            pass
        banner = b""
        try:
            banner = s.recv(256)
        except Exception:
            pass
        s.close()
        return banner.decode(errors="ignore").strip()
    except Exception:
        return ""

def check(ip, port):
    s = socket.socket()
    s.settimeout(1.0)
    try:
        s.connect((ip, port))
        s.close()
        return port, True
    except Exception:
        return port, False

def main():
    print("=== Authorized Scan + Version Report Tool ===")
    target = input("1) Enter target IP or hostname: ").strip()
    try:
        ip = resolve(target)
    except Exception:
        print("Could not resolve that target."); sys.exit(1)
    print(f"   Resolved to {ip}")
    ok = input("2) Do you have written permission to test this target? (yes/no): ").strip().lower()
    if ok != "yes":
        print("Permission not confirmed. Exiting."); sys.exit(0)

    print("3) Scanning common ports...")
    with ThreadPoolExecutor(max_workers=50) as ex:
        results = list(ex.map(lambda p: check(ip, p), COMMON))
    open_ports = [p for p, o in results if o]

    lines = []
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines.append(f"Scan report for {target} ({ip})")
    lines.append(f"Time: {stamp}")
    lines.append("")

    if not open_ports:
        lines.append("No common ports open.")
    else:
        for p in open_ports:
            name = COMMON[p]
            banner = grab_banner(ip, p)
            lines.append(f"Port {p} open - {name}")
            if banner:
                lines.append(f"    Banner: {banner.splitlines()[0][:80]}")
            hints = OLD_HINTS.get(name, [])
            flagged = [h for h in hints if h.lower() in banner.lower()]
            if flagged:
                lines.append(f"    Note: banner matches a known-old version pattern ({flagged[0]}).")
                lines.append(f"    Suggestion: check the vendor's advisories and update this service.")
            lines.append("")

    report = "\n".join(lines)
    print("\n" + report)
    fname = f"report_{ip.replace('.', '_')}.txt"
    open(fname, "w").write(report)
    print(f"Report saved to {fname}")

if __name__ == "__main__":
    main()
