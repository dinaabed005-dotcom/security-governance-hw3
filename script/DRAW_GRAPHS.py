"""Draw partial HW3 access-state diagrams from the reviewed evidence file."""

from html import escape
import json
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT / 'output'


def preconditions(connection):
    """For modeled reachability, both the firewall and listener must agree."""
    return connection['allowed_by_firewall'] and connection['documented_listener']


def postcondition(connection):
    """A validated network step establishes reachability, without granting a role."""
    if preconditions(connection):
        return 'reachable'
    return 'unverified'


def quoted(text):
    return json.dumps(text, ensure_ascii=False)


def unverified_node(node_id, *lines, fill='#fff1db', border='#a46620'):
    body = '<BR/>'.join(escape(line) for line in lines)
    status = '<FONT COLOR="#000000"><B><U>non verificato</U></B></FONT>'
    return (f'{node_id} [fillcolor="{fill}", color="{border}", '
            f'label=<{body}<BR/>{status}>];')


def draw(name, title, objective, connections, verification):
    # A non-strict directed graph permits parallel edges between the same states.
    lines = [
        'digraph evidence {',
        'rankdir=TB;',
        'graph [bgcolor="white", pad=0.25, nodesep=0.36, ranksep=0.6, '
        'labelloc="t", fontname="DejaVu Sans", fontsize=18, '
        f'label={quoted(title)}];',
        'node [shape=box, style="rounded,filled", fontname="DejaVu Sans", '
        'fillcolor="#f1f5fb", color="#7086a1", fontsize=12, margin="0.16,0.12"];',
        'edge [fontname="DejaVu Sans", fontsize=10, color="#24547e", '
        'fontcolor="#284664"];',
    ]
    sources = {c['source']: c['source_name'] for c in connections}
    for source, host_name in sources.items():
        label = f'{source} | {host_name}\nSorgente del collegamento'
        lines.append(f'{source} [label={quoted(label)}];')

    verified = [c for c in connections if postcondition(c) == 'reachable']
    if verified:
        target = objective['host']
        services = 'Servizi su ' + target + ' raggiungibili nel modello'
        if len(verified) == 1:
            services = f"{verified[0]['service']} su {target}\nRaggiungibile nel modello"
        lines.append(f'access [label={quoted(services)}, fillcolor="#e2f2eb", color="#45765c"];')
        lines.append(unverified_node('rights', *verification))
        lines.append('access -> rights [style=dashed, color="#a46620", label="Evidenza da confermare"];')

    unresolved = []
    for index, connection in enumerate(connections):
        source = connection['source']
        prefix = f"{connection['flow']} | " if connection['flow'] else ''
        service_port = f"{prefix}{connection['service']} · {connection['port']}"
        if postcondition(connection) == 'reachable':
            lines.append(f'{source} -> access [label={quoted(service_port)}];')
        else:
            node = f'gap_{index}'
            unresolved.append(node)
            reason = ('Listener assente dall’inventario' if connection['allowed_by_firewall']
                      else 'Permesso firewall non documentato')
            lines.append(unverified_node(node, f"{connection['service']} su {connection['destination']}", reason))
            lines.append(f'{source} -> {node} [style=dashed, color="#a46620", label={quoted(service_port)}];')

    lines.append(unverified_node('goal', f"Obiettivo su {objective['host']}",
                                  f"Privilegio richiesto: {objective['privilege']}",
                                  fill='#e8eef9', border='#637995'))
    bottom = ['rights'] if verified else unresolved
    lines.append('{ rank=same; ' + '; '.join([*bottom, 'goal']) + '; }')
    lines.append('}')

    dot = OUTPUT / f'{name}.dot'
    dot.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    subprocess.run(['dot', '-Tpng', '-Gdpi=150', str(dot), '-o',
                    str(OUTPUT / f'{name}.png')], check=True)


def main():
    evidence = json.loads((ROOT / 'evidence.json').read_text(encoding='utf-8'))
    OUTPUT.mkdir(exist_ok=True)
    graphs = {
        'G1': ('Clienti', ('Identità del DB applicativo censita', 'Diritti sui dati cliente da confermare')),
        'G2': ('Integrità della directory', ('Identità e diritti su H13', 'Da verificare con il cliente')),
        'G3': ('Dati finanziari', ('Fatture documentate da F4', 'Diritti su payroll e ledger da confermare')),
    }
    for goal_id, (title, verification) in graphs.items():
        connections = [c for c in evidence['connections'] if c['goal'] == goal_id]
        draw(goal_id, f'{goal_id} | {title}', evidence['goals'][goal_id], connections, verification)

    ldap = next(c for c in evidence['connections'] if c['goal'] == 'G2' and c['port'] == 389)
    draw('G2_H03', 'G2 | H03 verso H13', evidence['goals']['G2'], [ldap],
         ('Identità di servizio su H13', 'Account e permessi da confermare'))


if __name__ == '__main__':
    main()
