"""
Manage agent (client) keys.

    python manage_clients.py list
    python manage_clients.py revoke <client_id>   # block a lost/stolen machine right away
    python manage_clients.py reset  <client_id>   # forget its key so it can enroll again

revoke: the agent's key stops working at once, and it can't enroll again
        with the enrollment key. Its past alerts are kept.
reset:  clears the key and any revocation. The agent's next registration (with
        the enrollment key) gives it a new key. Use it when a machine lost its
        client.json, or to un-revoke one.
"""
import argparse
import sys

from db import init_db, clients_get_all, client_revoke, client_reset

def cmd_list(_args):
    clients = clients_get_all()
    if not clients:
        print("No clients registered.")
        return
    print(f"{'CLIENT ID':38} {'HOSTNAME':20} {'IP':16} STATUS")
    for c in clients:
        status = "REVOKED" if c["revoked"] else ("active" if c["has_key"] else "no key (not enrolled)")
        print(f"{c['client_id']:38} {(c['hostname'] or '')[:20]:20} {(c['ip'] or '')[:16]:16} {status}")

def cmd_revoke(args):
    if not client_revoke(args.client_id):
        sys.exit(f"No client with id '{args.client_id}'.")
    print(f"Revoked {args.client_id}: its key no longer works.")

def cmd_reset(args):
    if not client_reset(args.client_id):
        sys.exit(f"No client with id '{args.client_id}'.")
    print(f"Reset {args.client_id}: it will get a new key next time it registers.")

def main():
    parser = argparse.ArgumentParser(description="Manage agent keys.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="show all clients and their key status").set_defaults(func=cmd_list)
    p = sub.add_parser("revoke", help="block a client's key"); p.add_argument("client_id"); p.set_defaults(func=cmd_revoke)
    p = sub.add_parser("reset", help="clear a client's key so it can enroll again"); p.add_argument("client_id"); p.set_defaults(func=cmd_reset)
    args = parser.parse_args()
    init_db()
    args.func(args)

if __name__ == "__main__":
    main()
