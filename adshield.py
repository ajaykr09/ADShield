#!/usr/bin/env python3
"""
ADShield — Active Directory Privilege Escalation Scanner (prototype)

Usage:
  # Demo mode (no AD required)
  python3 adshield.py --demo

  # Live mode (requires LDAP host and credentials) - USE IN A LAB ONLY
  python3 adshield.py --host ad.example.local --user "CONTOSO\\svc-scanner" --password "Secret" --base-dn "DC=contoso,DC=local" --out findings.json
"""
import argparse
import sys
from rich import print
from modules.ldap_connector import LDAPConnector
from modules.graph_analysis import GraphAnalyzer

def main():
    parser = argparse.ArgumentParser(description="ADShield — Active Directory privilege escalation scanner (prototype)")
    parser.add_argument("--demo", action="store_true", help="Run demo analysis using bundled sample data")
    parser.add_argument("--host", help="LDAP/AD host")
    parser.add_argument("--user", help="Bind user (DOMAIN\\user or user@domain)")
    parser.add_argument("--password", help="Bind password")
    parser.add_argument("--base-dn", help="Base DN to search (e.g. DC=example,DC=com)")
    parser.add_argument("--out", help="Write report to JSON file", default=None)
    parser.add_argument("--targets", nargs="+", help="High-privilege group names to check (default: Domain Admins)", default=["Domain Admins"])
    args = parser.parse_args()

    analyzer = GraphAnalyzer()

    if args.demo:
        print("[bold green]Running ADShield in demo mode (no AD connection).[/bold green]")
        analyzer.load_from_demo()
    else:
        if not (args.host and args.user and args.password and args.base_dn):
            print("[red]Live mode requires --host --user --password --base-dn[/red]")
            sys.exit(1)
        print(f"[yellow]Connecting to LDAP host {args.host} as {args.user}[/yellow]")
        conn = LDAPConnector(args.host, args.user, args.password, args.base_dn)
        if not conn.connect():
            print("[red]LDAP connection failed. Exiting.[/red]")
            sys.exit(1)
        data = conn.enumerate_core()
        analyzer.build_graph_from_ldap(data)

    # Analyze: find paths from principals to high-priv groups
    results = analyzer.find_privilege_paths(target_group_names=args.targets)
    if args.out:
        analyzer.write_report(args.out, results)
        print(f"[green]Report written to {args.out}[/green]")

    # Print a readable summary
    print("\n[bold underline]Summary of potential escalation paths[/bold underline]")
    if not results:
        print("[green]No easy escalation paths to specified high-priv groups found in dataset.[/green]")
    else:
        for idx, r in enumerate(results, 1):
            print(f"\n[bold]{idx}. Path to '{r['target']}' (length {len(r['path'])-1})[/bold]")
            print("  -> " + " -> ".join(r['path']))
            if r.get("note"):
                print(f"  [italic yellow]Note: {r['note']}[/italic yellow]")

if __name__ == '__main__':
    main()

