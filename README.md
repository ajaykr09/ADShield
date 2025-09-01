# ADShield — Active Directory Privilege Escalation Scanner

**ADShield** is a lightweight prototype scanner that identifies membership-based privilege escalation paths in Active Directory (e.g., attacker paths that lead to Domain Admins via group inheritance). It provides a safe demo mode (no AD connection) and an optional live mode for lab environments.

## Features
- Builds a graph of users, groups, and service accounts.
- Detects membership chains that lead to high-privilege groups (e.g., Domain Admins).
- Demo mode with bundled sample data for safe testing.
- Optional live LDAP enumeration (lab only) using `ldap3`.
- Exports JSON reports of potential escalation paths.

## Quick start (demo)
```bash
python3 adshield.py --demo

