"""Esporta raggiungibilità diretta e privilegi censiti dal JSON di HW3.

Mettere questo file accanto a LOADER.py della Task 1. L'analisi usa
l'inventario locale e non avvia connessioni di rete.
"""

import argparse
from collections import Counter, defaultdict
import csv
from pathlib import Path

from LOADER import INTERNET, read_model, reachability


def format_ports(ports):
    return '|'.join(str(port) for port in sorted(ports))


def connection_rows(hosts, rules):
    _, allowed_by_pair, effective_by_pair = reachability(hosts, rules)
    by_host_and_direction = defaultdict(list)

    for (source, destination), allowed in sorted(allowed_by_pair.items()):
        if not allowed:
            continue

        effective = effective_by_pair[source, destination]
        unconfirmed = allowed - effective
        if destination == INTERNET:
            status = 'destinazione_esterna_non_censita'
        elif not effective:
            status = 'servizio_non_censito_sulle_porte_consentite'
        elif unconfirmed:
            status = 'alcune_porte_senza_servizio_censito'
        else:
            status = 'confermato_nel_modello'

        connection = (
            format_ports(allowed), format_ports(effective), format_ports(unconfirmed),
            status, 'non_determinati_dalla_regola_firewall',
        )
        if source in hosts:
            by_host_and_direction[source, 'uscita'].append((destination, *connection))
        if destination in hosts:
            by_host_and_direction[destination, 'ingresso'].append((source, *connection))

    for host in sorted(hosts):
        for direction in ('ingresso', 'uscita'):
            connections = by_host_and_direction[host, direction]
            if not connections:
                yield host, direction, '', '', '', '', 'nessun_flusso_consentito', ''
            for peer, *details in sorted(connections):
                yield host, direction, peer, *details


def privilege_rows(hosts):
    for host, info in sorted(hosts.items()):
        counts = Counter(account['privilege'] for account in info['accounts'])
        if not counts:
            yield host, 'non_censiti', 0
        for privilege, count in sorted(counts.items()):
            yield host, privilege, count


def write_csv(path, columns, rows):
    with path.open('w', encoding='utf-8-sig', newline='') as file:
        writer = csv.writer(file)
        writer.writerow(columns)
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('network', type=Path, help='JSON della rete assegnata')
    parser.add_argument('--output', type=Path, default=Path('output'),
                        help='cartella di destinazione dei CSV (predefinita: output)')
    args = parser.parse_args()

    try:
        _, hosts, rules, _, _, _ = read_model(args.network)
        args.output.mkdir(parents=True, exist_ok=True)
        write_csv(args.output / 'host_connections.csv', (
            'host', 'direzione', 'controparte', 'porte_consentite',
            'porte_con_servizio_censito', 'porte_non_confermate', 'stato',
            'privilegi_della_connessione',
        ), connection_rows(hosts, rules))
        write_csv(args.output / 'host_privileges.csv', (
            'host', 'privilegio_account_censito', 'numero_account',
        ), privilege_rows(hosts))
    except (OSError, ValueError) as error:
        parser.exit(1, f'Errore: {error}\n')

    print(f'Analizzati {len(hosts)} host. CSV salvati in {args.output}.')


if __name__ == '__main__':
    main()
