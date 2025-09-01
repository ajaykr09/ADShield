import json
import networkx as nx
from rich import print

class GraphAnalyzer:
    def __init__(self):
        self.G = nx.DiGraph()

    def build_graph_from_ldap(self, data):
        """Build graph from ldap enumerate_core output."""
        # Add groups
        for g in data.get('groups', []):
            self.G.add_node(g['name'], type='group', dn=g.get('dn'))
        # Add users
        for u in data.get('users', []):
            self.G.add_node(u['name'], type='user', dn=u.get('dn'), objectClass=u.get('objectClass', []))
        # Add service accounts
        for s in data.get('service_accounts', []):
            self.G.add_node(s['name'], type='service', dn=s.get('dn'))

        # Add membership edges (member -> group)
        for member_dn, group_name in data.get('memberships', []):
            member_name = self._short_name_from_dn(member_dn)
            if not self.G.has_node(member_name):
                self.G.add_node(member_name, type='unknown', dn=member_dn)
            self.G.add_edge(member_name, group_name)

    def load_from_demo(self, path="sample_data.json"):
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        self.build_graph_from_demo(data)

    def build_graph_from_demo(self, data):
        for g in data.get('groups', []):
            self.G.add_node(g['name'], type='group')
        for u in data.get('users', []):
            self.G.add_node(u['name'], type='user')
        for s in data.get('service_accounts', []):
            self.G.add_node(s['name'], type='service')
        for member, group in data.get('memberships', []):
            if not self.G.has_node(member):
                self.G.add_node(member, type='user_or_service')
            self.G.add_edge(member, group)

    def _short_name_from_dn(self, dn):
        try:
            parts = dn.split(',')
            first = parts[0]
            if '=' in first:
                return first.split('=')[1]
            return dn
        except Exception:
            return dn

    def find_privilege_paths(self, target_group_names=None, max_length=6):
        if target_group_names is None:
            target_group_names = ["Domain Admins"]
        results = []
        for node in self.G.nodes():
            if self.G.nodes[node].get('type') == 'group':
                continue
            for target in target_group_names:
                if target not in self.G:
                    continue
                try:
                    path = nx.shortest_path(self.G, source=node, target=target)
                    if 1 < len(path) <= max_length:
                        results.append({
                            'source': node,
                            'target': target,
                            'path': path
                            })
                except nx.NetworkXNoPath:
                    continue
        results = sorted(results, key=lambda r: len(r['path']))
        return results

    def write_report(self, outpath, results):
        with open(outpath, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
        print(f"[green]Wrote JSON report to {outpath}[/green]")

