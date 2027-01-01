#!/usr/bin/env python3
"""
example usage: poetry run python aegis_decrypt.py -h
"""

import argparse
import getpass
import sys
import keyring
from os import path, getcwd
import os
from glob import glob
from importlib.metadata import version, PackageNotFoundError
import re

from src.aegis_db import AegisDB
from src.output import Output
from datetime import datetime

def safe_keyring_get_password(service, username):
    """Retrieve a password only when a usable keyring backend exists."""
    try:
        backend = keyring.get_keyring()

        if backend.priority < 1:
            return None

        return keyring.get_password(service, username)

    except Exception as exc:
        print(f"Keyring unavailable: {exc}")
        return None
    
def get_program_version():
    try:
        return version("aegis_decrypt")
    except PackageNotFoundError:
        return "Development"
    
def main() -> None:
    """
    Aegis decryptor main function.
    """
    #AEGIS_DECRYPT_BUILD_TIMESTAMP = datetime.fromtimestamp(path.getmtime(sys.executable)).astimezone().strftime("%Y-%m-%d %H:%M:%S %z")
    #print(f"Build timestamp: {AEGIS_DECRYPT_BUILD_TIMESTAMP}", flush=True)
    BASE_DIR = path.dirname(path.abspath(__file__))

    parser = argparse.ArgumentParser(
        prog="aegis_decrypt.py",
        description="Aegis Decrypt v"
        + get_program_version()
        + ". This program comes with ABSOLUTELY NO WARRANTY. This is free software, and you are welcome to redistribute it under certain conditions; type 'aegis_decrypt.py --license' for details. "
        "This program decrypts an Aegis vault and produce an output as requested. Exported and unencrypted files are placed in a folder `export/` created inside the folder where the vault is.",
        add_help=True,
    )
    parser.add_argument("--license", help="Show license file.", action="store_true")
    parser.add_argument(
        "--vault",
        dest="vault",
        required=False,
        help="The encrypted Aegis vault file or a folder containing only Aegis vault files. If it is a folder, the most recent file is considered.",
    )
    password_group = parser.add_mutually_exclusive_group()

    password_group.add_argument(
        "--password",
        dest="password",
        required=False,
        help="The vault password. Use it at your own risk since terminal history is usually saved on the device.",
    )

    password_group.add_argument(
        "--password-file",
        dest="password_file",
        required=False,
        help="Read the vault password from the specified file.",
    )

    parser.add_argument(
        "--entryname",
        dest="entryname",
        required=False,
        help="The name of the entry for which you want to generate the output.",
    )
    parser.add_argument(
        "--issuer",
        dest="issuer",
        required=False,
        help="The name of the issuer for which you want to generate the output.",
    )
    parser.add_argument(
        "--search",
        dest="search",
        required=False,
        help="Search for a string in all fields of all entries including the note field.",
    )
    parser.add_argument(
        "--output",
        dest="output",
        required=False,
        choices=["csv", "csv_otpauth", "json", "otp", "qrcode", "stdout"],
        default="otp",
        help="The output format. OTP generation is supported only for TOTP protocol. `qrcode` is the most suitable format for printing a paper backup. Default: %(default)s",
    )

    args = parser.parse_args()

    if args.license:

        # First look inside the PyInstaller bundle.
        if getattr(sys, "frozen", False):
            license_file = path.join(sys._MEIPASS, "LICENSE")
        else:
            license_file = path.join(BASE_DIR, "LICENSE")

        # Fall back to a LICENSE file beside the executable.
        if not path.isfile(license_file):
            license_file = path.join(
                path.dirname(sys.executable),
                "LICENSE"
            )

        if not path.isfile(license_file):
            raise FileNotFoundError(
                "LICENSE file not found in the application bundle "
                "or beside the executable."
            )

        with open(license_file, "r", encoding="utf-8") as file:
            print(file.read())

        return

    if args.vault is None:
        search_dirs = [getcwd()]
        # Add the directory containing the executable (PyInstaller compatible)
        exe_dir = path.dirname(path.abspath(sys.executable))
        if exe_dir not in search_dirs:
            search_dirs.append(exe_dir)

        # Search all directories for vault files
        vault_files = []

        for directory in search_dirs:
            candidates = glob(path.join(directory, "aegis-backup*.json"))

            for vault_file in candidates:
                if is_ignored_vault_file(vault_file):
                    print(f"Ignoring file: {path.basename(vault_file)}", flush=True)
                    continue

                vault_files.append(vault_file)

        if not vault_files:
            searched_dirs = "\n".join(f"  {d}" for d in search_dirs)
            raise ValueError(
                f"No aegis-backup*.json vault files found in:\n{searched_dirs}"
            )

        print("No vault specified. Searching directories:", flush=True)
        for directory in search_dirs:
            print(f"  {directory}", flush=True)

        # Sort by modification time (newest first)
        sorted_vault_files = sorted(vault_files, key=path.getmtime, reverse=True)
        if len(sorted_vault_files) > 1:
            print("Found vault files (newest first):", flush=True)
            for i, vault_file in enumerate(sorted_vault_files, start=1):
                print(f"  {i}. {vault_file}")

        args.vault = sorted_vault_files[0]
        print(f"No vault specified. Using file: {args.vault}", flush=True)

    # If someone directly specifies an ignored file using --vault, you can reject it too.   
    if path.isfile(args.vault) and is_ignored_vault_file(args.vault):
        raise ValueError(
            f"Ignoring generated/non-encrypted file: {args.vault}"
        )

    if path.isfile(args.vault):
        db = AegisDB(args.vault, _get_password(args))
    elif path.isdir(args.vault):
        vault_files = []

        candidates = glob(path.join(args.vault, "aegis-backup*.json"))

        for vault_file in candidates:
            if is_ignored_vault_file(vault_file):
                print(f"Ignoring file: {path.basename(vault_file)}", flush=True)
                continue

            vault_files.append(vault_file)
            # Get only JSON files in the folder

        if not vault_files:
            raise ValueError(
                f"Directory {args.vault} contains no aegis-backup*.json vault files."
            )

        # Sort files by modification time (newest first)
        sorted_vault_files = sorted(vault_files, key=path.getmtime, reverse=True)

        if len(sorted_vault_files) > 1:
            print(f"Directory {args.vault} - Found vault files (newest first): ", flush=True)
            for i, vault_file in enumerate(sorted_vault_files, start=1):
                #print(f"  {i}. {vault_file} (modified: {datetime.fromtimestamp(path.getmtime(vault_file)):%Y-%m-%d %H:%M:%S})")
                print(f"  {i}. {vault_file} ", flush=True)

        print(f"Using file {sorted_vault_files[0]}", flush=True)
        db = AegisDB(sorted_vault_files[0], _get_password(args))
        
    else:
        raise ValueError(f"Invalid file or folder: {args.vault}")

    # Get the complete decrypted database.
    database = db.decrypt()

    # Extract entries for searching and filtering.
    all_entries = database.get("entries", [])


    if args.search is not None:
        entries = db.search(args.search)
        print(f"Found {len(entries)} entries matching search term '{args.search}'.")
    elif args.entryname is None and args.issuer is None:
        entries = all_entries
        print(f"Found {len(entries)} entries.")
    else:
        entries = [
            entry for entry in all_entries
            if (
                args.entryname is None
                or args.entryname.lower() in entry.get("name", "").lower()
            )
            and (
                args.issuer is None
                or args.issuer.lower() in entry.get("issuer", "").lower()
            )
        ]

        print(
            f"Found {len(entries)} entries filtering by "
            f"{args.entryname} entry name and {args.issuer} issuer."
        )
        
    if entries:
        output = Output(
            database=database,
            entry_name=args.entryname,
            export_base_path=path.dirname(db.get_db_path()),
            search_term=args.search,
            source_filename=db.get_db_path()
        )

        # Keep only the matching entries for CSV, OTP, QR code, etc.
        output._entries = entries

        match args.output:
            case "csv":
                output.csv()
            case "csv_otpauth":
                output.csv_otpauth()
            case "qrcode":
                output.qrcode()
            case "json":
                output.json()
            case "otp":
                output.otp()
            case "stdout":
                output.stdout()

    else:
        print("No entries found.")


def _get_password(args) -> str:

    # 1. --password
    if args.password is not None:
        return args.password
    
    # 2. --password-file
    if args.password_file is not None:
        try:
            with open(args.password_file, "r") as file:
                password = file.read().rstrip("\r\n")
        except OSError as e:
            raise ValueError(
                f"Unable to read password file '{args.password_file}': {e}"
            ) from e

        if not password:
            raise ValueError(
                f"Password file '{args.password_file}' is empty."
            )

        return password
    
    #3  AEGIS_DECRYPT_PASSWORD environment variable
        ## set in powershell: $env:AEGIS_DECRYPT_PASSWORD = 'xxxxxx'
        ## set in cmd: set "AEGIS_DECRYPT_PASSWORD=xxxxxx"
        ## delete in powershell: $env:AEGIS_DECRYPT_PASSWORD = $null
        ## delete in cmd: set "AEGIS_DECRYPT_PASSWORD="

    password = os.environ.get("AEGIS_DECRYPT_PASSWORD")
    if password is not None:
        print("Password found in environment variable AEGIS_DECRYPT_PASSWORD.")
        return password

    # 4. Windows/Linux Credential Manager
        ## Set the password - python -m keyring set aegis_decrypt vault
        ## Get the password - python -m keyring get aegis_decrypt vault
        ## update the password - python -m keyring set aegis_decrypt vault
        ## Delete the password - python -m keyring del aegis_decrypt vault
    password = safe_keyring_get_password("aegis_decrypt", "vault")
    if password is not None:
        print("Password found in OS Credential Manager.")
        return password
    
    # 5. Interactive prompt
    return getpass.getpass("Vault password: ") 

def is_ignored_vault_file(filename):
    stem = path.splitext(path.basename(filename))[0].lower()

    # Remove timestamp suffix, e.g. -20261210-091044.
    stem = re.sub(r"-\d{8}-\d{6}$", "", stem)

    # Remove numeric suffix, e.g. -1, -2.
    stem = re.sub(r"-\d+$", "", stem)

    return stem.endswith((
        "-updated",
        "-decrypted",
        "-edited",
        "-edited-uncrypted",
        "-plain",
    ))

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)
