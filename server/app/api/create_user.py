"""
Create a dashboard user, or reset an existing user's password.

    python create_user.py <username> [--email you@example.com]
    python create_user.py <username> --reset

The password is asked for interactively (never pass it on the command line,
where it would end up in shell history).
"""
import argparse
import getpass
import sys

from db import init_db, user_create, user_set_password

MIN_LENGTH = 8

def ask_password():
    pw = getpass.getpass("Password: ")
    if len(pw) < MIN_LENGTH:
        sys.exit(f"Password must be at least {MIN_LENGTH} characters.")
    if pw != getpass.getpass("Repeat password: "):
        sys.exit("Passwords do not match.")
    return pw

def main():
    parser = argparse.ArgumentParser(description="Create a dashboard user or reset a password.")
    parser.add_argument("username")
    parser.add_argument("--email", default=None)
    parser.add_argument("--reset", action="store_true", help="change the password of an existing user")
    args = parser.parse_args()

    init_db()
    password = ask_password()

    if args.reset:
        if not user_set_password(args.username, password):
            sys.exit(f"No user named '{args.username}'.")
        print(f"Password updated for '{args.username}'.")
    else:
        try:
            user_create(args.username, password, args.email)
        except ValueError as e:
            sys.exit(str(e))
        print(f"User '{args.username}' created.")

if __name__ == "__main__":
    main()
