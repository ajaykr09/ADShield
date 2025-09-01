from ldap3 import Server, Connection, ALL, NTLM, SUBTREE
from rich import print

class LDAPConnector:
    """
    Lightweight LDAP connector for AD enumeration.
    NOTE: Use live mode only in lab or with explicit permission.
    """
    def __init__(self, host, user, password, base_dn, use_ssl=False):
        self.host = host
        self.user = user
        self.password = password
        self.base_dn = base_dn
        self.use_ssl = use_ssl
        self.conn = None

    def connect(self):
        try:
            server = Server(self.host, get_info=ALL, use_ssl=self.use_ssl)
            # If user in DOMAIN\user form, try NTLM
            if '\\' in self.user:
                self.conn = Connection(server, user=self.user, password=self.password, authentication=NTLM, auto_bind=True)
            else:
                self.conn = Connection(server, user=self.user, password=self.password, auto_bind=True)
            print("[green]LDAP bind successful[/green]")
            return True
        except Exception as e:
            print(f"[red]LDAP bind error: {e}[/red]")
            return False

    def enumerate_core(self):
        """
        Return a dict with lists: users, groups, service_accounts, memberships (edges)
        memberships: list of (member_dn, group_name)
        """
        if not self.conn:
            raise RuntimeError("Not connected")

        users = []
        groups = []
        service_accounts = []
        memberships = []

        # Fetch groups
        self.conn.search(
                search_base=self.base_dn,
                search_filter="(objectClass=group)",
                search_scope=SUBTREE,
                attributes=['distinguishedName', 'sAMAccountName', 'member']
                )
        for entry in self.conn.entries:
            dn = str(entry.distinguishedName)
            name = str(entry.sAMAccountName) if 'sAMAccountName' in entry else dn
            groups.append({'dn': dn, 'name': name})

        # Fetch users and managed service accounts
        self.conn.search(
                search_base=self.base_dn,
                search_filter="(|(objectClass=user)(objectClass=msDS-ManagedServiceAccount))",
                search_scope=SUBTREE,
                attributes=['distinguishedName', 'sAMAccountName', 'objectClass']
                )
        for entry in self.conn.entries:
            dn = str(entry.distinguishedName)
            name = str(entry.sAMAccountName) if 'sAMAccountName' in entry else dn
            classes = [str(c) for c in entry.objectClass] if 'objectClass' in entry else []
            users.append({'dn': dn, 'name': name, 'objectClass': classes})
            if 'msDS-ManagedServiceAccount' in classes:
                service_accounts.append({'dn': dn, 'name': name})

        # Map memberships by reading member attributes on groups
        self.conn.search(
                search_base=self.base_dn,
                search_filter="(objectClass=group)",
                search_scope=SUBTREE,
                attributes=['distinguishedName', 'sAMAccountName', 'member']
                )
        for entry in self.conn.entries:
            grp_name = str(entry.sAMAccountName) if 'sAMAccountName' in entry else str(entry.distinguishedName)
            if 'member' in entry:
                for m in entry.member:
                    mstr = str(m)
                    memberships.append((mstr, grp_name))

        return {
                'users': users,
                'groups': groups,
                'service_accounts': service_accounts,
                'memberships': memberships
                }

