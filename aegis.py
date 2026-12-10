
import argparse
import sys

import aegis_decrypt
import aegis_encrypt
from datetime import datetime
from os import path, getcwd

import argparse
import sys

import aegis_decrypt
import aegis_encrypt


class AegisArgumentParser(argparse.ArgumentParser):

    def format_help(self):
        help_text = super().format_help()

        help_text = help_text.replace(
            "decrypt          Decrypt an Aegis vault.",
            "decrypt          Decrypt an Aegis vault. (options: -h, --help)"
        )

        help_text = help_text.replace(
            "encrypt          Encrypt/Update an Aegis plaintext or encrypted database.",
            "encrypt          Encrypt/Update an Aegis plaintext or encrypted database. (options: -h, --help)"
        )

        return help_text

def main():

    AEGIS_DECRYPT_BUILD_TIMESTAMP = datetime.fromtimestamp(path.getmtime(sys.executable)).astimezone().strftime("%Y-%m-%d %H:%M:%S %z")
    print(f"Build timestamp: {AEGIS_DECRYPT_BUILD_TIMESTAMP}", flush=True)
    
    parser = AegisArgumentParser(
        description="Aegis vault encryption and decryption utility."
    )

    subparsers = parser.add_subparsers(
        dest="operation",
        required=True,
    )

    subparsers.add_parser(
        "decrypt",
        aliases=["d", "D"],
        add_help=False,
        help="Decrypt an Aegis vault."
    )

    subparsers.add_parser(
        "encrypt",
        aliases=["e", "E"],
        add_help=False,
        help="Encrypt/Update an Aegis plaintext or encrypted database."
    )

    # Make the operation case-insensitive.
    if len(sys.argv) > 1:
        sys.argv[1] = sys.argv[1].lower()

    args, remaining_args = parser.parse_known_args()

    operation = args.operation

    if operation in ("e", "encrypt"):
        operation = "encrypt"
    elif operation in ("d", "decrypt"):
        operation = "decrypt"
    else:
        parser.error("operation must be encrypt (e) or decrypt (d)")

    try:
        if operation == "decrypt":
            sys.argv = ["aegis_decrypt.py"] + remaining_args
            aegis_decrypt.main()

        elif operation == "encrypt":
            sys.argv = ["aegis_encrypt.py"] + remaining_args
            aegis_encrypt.main()

    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
