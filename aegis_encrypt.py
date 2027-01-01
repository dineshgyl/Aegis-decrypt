
#!/usr/bin/env python3
"""
Example usage:
    poetry run python aegis_encrypt.py -h
    poetry run python aegis_encrypt.py
    poetry run python aegis_encrypt.py --input ./testdata/aegis-backup.json
    poetry run python aegis_encrypt.py --input ./testdata/aegis-backup.json --output ./testdata/export
    poetry run python aegis_encrypt.py --no-edit
"""

import argparse
import getpass
import difflib
import re
import io
import json
import keyring
import os
import sys
import tkinter as tk

from tkinter import messagebox, scrolledtext
from glob import glob
from os import path, getcwd
from datetime import datetime
from importlib.metadata import version, PackageNotFoundError

from src.aegis_db import AegisDB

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
    Accept either an encrypted Aegis vault or a plaintext Aegis database,
    optionally edit notes, encrypt the database, and compare the result.
    """

    #AEGIS_ENCRYPT_BUILD_TIMESTAMP = datetime.fromtimestamp(path.getmtime(sys.executable)).astimezone().strftime("%Y-%m-%d %H:%M:%S %z")
    #print(f"Build timestamp: {AEGIS_ENCRYPT_BUILD_TIMESTAMP}", flush=True)
    BASE_DIR = path.dirname(path.abspath(__file__))

    try:
        program_version = get_program_version()
    except Exception:
        program_version = "unknown"

    parser = argparse.ArgumentParser(
        prog="aegis_encrypt.py",
        description=(
            f"Aegis Encrypt v{program_version}. This program comes with "
            "ABSOLUTELY NO WARRANTY. This is free software, and you are "
            "welcome to redistribute it under certain conditions; type "
            "'aegis_encrypt.py --license' for details. Accepts either an "
            "encrypted Aegis vault or a plaintext Aegis database."
        ),
        add_help=True,
    )

    parser.add_argument(
        "--license",
        help="Show license file.",
        action="store_true",
    )

    parser.add_argument(
        "--plain",
        "--input",
        dest="plain",
        required=False,
        help="Input Aegis JSON file (encrypted vault or plaintext database).",
    )

    parser.add_argument(
        "--output",
        dest="output",
        required=False,
        help="Output directory for the decrypted and newly encrypted JSON files.",
    )

    parser.add_argument(
        "--no-edit",
        action="store_true",
        help="Skip the interactive note editor.",
    )

    password_group = parser.add_mutually_exclusive_group()

    password_group.add_argument(
        "--password",
        dest="password",
        required=False,
        help=(
            "The vault password. Use it at your own risk since terminal "
            "history is usually saved on the device."
        ),
    )

    password_group.add_argument(
        "--password-file",
        dest="password_file",
        required=False,
        help="Read the vault password from the specified file.",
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

    # Locate the newest valid encrypted or plaintext backup when no input
    # file was specified. Candidate files are identified by JSON structure,
    # not merely by their filenames.
    if args.plain is None:
        search_dirs = [getcwd()]
        exe_dir = path.dirname(path.abspath(sys.executable))

        if exe_dir not in search_dirs:
            search_dirs.append(exe_dir)

        input_files = []
        for directory in search_dirs:
            input_files.extend(glob(path.join(directory, "aegis-backup*.json")))

        input_files = list(dict.fromkeys(path.abspath(f) for f in input_files))
        valid_candidates = []
        ignored_candidates = []

        for input_file in input_files:
            stem = path.splitext(path.basename(input_file))[0].lower()

            # Strip a numeric collision suffix (for example -encrypted-2).
            if stem.rsplit("-", 1)[-1].isdigit():
                stem = stem.rsplit("-", 1)[0]

            # Do not select files generated by this script as the next input.
            if stem.endswith((
                "-encrypted",
                "-updated",
                "-decrypted",
                "-edited",
                "-edited-uncrypted",
            )):
                continue

            try:
                with io.open(input_file, "r", encoding="utf-8") as f:
                    candidate_data = json.load(f)

                if identify_aegis_json(candidate_data):
                    valid_candidates.append(input_file)
                else:
                    ignored_candidates.append((input_file, "unrecognized Aegis JSON structure"))
            except (OSError, json.JSONDecodeError) as exc:
                ignored_candidates.append((input_file, str(exc)))

        if not valid_candidates:
            searched_dirs = "\n".join(f"  {d}" for d in search_dirs)
            raise ValueError(
                "No valid encrypted or plaintext aegis-backup*.json files found in:\n"
                f"{searched_dirs}\n"
                "Specify an encrypted or plaintext JSON file with --input."
            )

        print("No input vault specified. Searching directories:", flush=True)
        for directory in search_dirs:
            print(f"  {directory}", flush=True)

        valid_candidates.sort(key=path.getmtime, reverse=True)
        print("Found valid Aegis backup files (newest first):", flush=True)
        for i, input_file in enumerate(valid_candidates, start=1):
            print(
                f"  {i}. {input_file} "
                f"(modified {datetime.fromtimestamp(path.getmtime(input_file)).astimezone()})",
                flush=True,
            )

        if ignored_candidates:
            print(
                f"Ignored {len(ignored_candidates)} matching file(s) that were not valid Aegis JSON:",
                flush=True,
            )
            for ignored_file, reason in ignored_candidates:
                print(f"  - {path.basename(ignored_file)} ({reason})", flush=True)

        args.plain = valid_candidates[0]
        print(f"Using newest valid file: {args.plain}", flush=True)

    if not path.isfile(args.plain):
        raise ValueError(f"Input file does not exist: {args.plain}")

    # Read JSON and identify whether it is an encrypted vault or plaintext DB.
    try:
        with io.open(args.plain, "r", encoding="utf-8") as f:
            input_data = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        raise ValueError(
            f"Unable to read input JSON '{args.plain}': {e}"
        ) from e

    if not isinstance(input_data, dict):
        raise ValueError("Invalid Aegis JSON: expected a JSON object.")

    input_type = identify_aegis_json(input_data)

    if input_type is None:
        raise ValueError(
            "Unrecognized Aegis JSON. Expected an encrypted vault, "
            "Android export, or plaintext database."
        )

    is_encrypted = input_type == "encrypted"
    is_plaintext = input_type == "plaintext"
    is_android_export = input_type == "android_export"

    # Get password for encryption and, when necessary, decryption.
    password = _get_password(args)

    if is_encrypted:
        print("Encrypted Aegis vault detected.", flush=True)
        print("Decrypting input vault...", flush=True)

        database = AegisDB(args.plain, password).decrypt()
        validate_database(database)

        print(
            f"Decryption completed. Found {len(database['entries'])} entries.",
            flush=True,
        )

        save_plaintext = ask_save_plaintext(args.no_edit)
        comparison_mode = "encrypted"
        original_plain_database = None

    elif is_android_export:
        print("Aegis Android export detected.", flush=True)

        # The database is already decrypted inside the outer JSON.
        database = input_data["db"]
        validate_database(database)

        import copy
        original_plain_database = copy.deepcopy(database)

        save_plaintext = False
        comparison_mode = "plaintext"

        print(
            f"Found {len(database['entries'])} entries.",
            flush=True,
        )

    else:
        print("Plaintext Aegis database detected.", flush=True)

        database = input_data
        validate_database(database)

        import copy
        original_plain_database = copy.deepcopy(database)

        save_plaintext = False
        comparison_mode = "plaintext"

        print(
            f"Found {len(database['entries'])} entries.",
            flush=True,
        )
    entries = database["entries"]

    # Determine output directory.
    # --output always represents a directory, never a filename.
    if args.output:
        output_dir = path.abspath(args.output)
    else:
        output_dir = path.dirname(path.abspath(args.plain))

    if path.exists(output_dir) and not path.isdir(output_dir):
        raise ValueError(
            f"Output path exists but is not a directory: {output_dir}"
        )

    os.makedirs(output_dir, exist_ok=True)

    # Generate filenames using the original input backup name.
    input_stem = path.splitext(path.basename(args.plain))[0]
    base_stem = normalized_base_stem(input_stem)

    input_abs = path.abspath(args.plain)

    # New encrypted vault.
    encrypted_output = choose_output_path(
        output_dir,
        base_stem + "-encrypted",
        protected_paths=[args.plain],
    )

    # Decrypted plaintext database.
    decrypted_output = choose_output_path(
        output_dir,
        base_stem + "-decrypted",
        protected_paths=[args.plain, encrypted_output],
    )

    # AegisDB and comparison functions expect args.output to be a file path.
    args.output = encrypted_output
    output_abs = path.abspath(args.output)

    # Save the original decrypted plaintext copy BEFORE opening the editor.
    # This copy remains available even if the user later cancels editing.
    if is_encrypted and save_plaintext:

        if path.abspath(decrypted_output) in (input_abs, output_abs):
            raise ValueError(
                "The decrypted plaintext output path conflicts with another file."
            )

        write_database_json(database, decrypted_output)
        print(
            f"Original decrypted plaintext database saved to: {decrypted_output}",
            flush=True,
        )

    # Edit notes unless --no-edit was specified.
    if not args.no_edit:
        edit_notes(entries)

    # Encrypt the complete database, including all top-level fields.
    # The edited plaintext save prompt is deliberately shown AFTER encryption
    # succeeds, regardless of whether the input was encrypted, plaintext,
    # or an Android export.
    db = AegisDB(args.output, password)
    db.encrypt(database)

    print(
        f"Encryption completed successfully. Output: {args.output}",
        flush=True,
    )

    # Ask whether to save the edited plaintext database as a separate file.
    # This applies to plaintext, Android-export, and encrypted inputs.
    if not args.no_edit:
        if ask_save_edited_plaintext():
            edited_output = choose_output_path(
                output_dir,
                base_stem + "-edited-uncrypted",
                protected_paths=[
                    args.plain,
                    args.output,
                    decrypted_output if is_encrypted and save_plaintext else args.plain,
                ],
            )

            if path.abspath(edited_output) in (input_abs, output_abs):
                raise ValueError(
                    "The edited plaintext output path conflicts with another file."
                )

            write_database_json(database, edited_output)
            print(
                f"Edited plaintext database saved to: {edited_output}",
                flush=True,
            )

    # Compare the new encrypted vault against the original input.
    if comparison_mode == "encrypted":
        compare_vaults(args.plain, args.output, password)
    else:
        compare_databases(
            original_plain_database,
            args.output,
            password,
            original_path=args.plain,
            new_path=args.output,
        )


def validate_database(database: dict) -> None:
    """Validate the decrypted/plain Aegis database structure."""

    if not isinstance(database, dict):
        raise ValueError("Invalid Aegis database.")

    if database.get("version") != 3:
        raise ValueError("Unsupported Aegis database version.")

    if not isinstance(database.get("entries"), list):
        raise ValueError("Aegis database entries are missing or invalid.")

    # Some Aegis databases may omit the top-level groups field.
    if "groups" in database and not isinstance(database["groups"], list):
        raise ValueError("Aegis database groups are invalid.")

def identify_aegis_json(data):
    """Identify standard encrypted, plaintext, or Android-export JSON."""

    if not isinstance(data, dict):
        return None

    # Standard plaintext database.
    if (
        data.get("version") == 3
        and isinstance(data.get("entries"), list)
    ):
        return "plaintext"

    # Aegis Android export containing an already decrypted database.
    if (
        data.get("version") == 1
        and isinstance(data.get("header"), dict)
        and isinstance(data.get("db"), dict)
        and data["db"].get("version") == 3
        and isinstance(data["db"].get("entries"), list)
    ):
        return "android_export"

    # Standard encrypted backup.
    if (
        data.get("version") == 1
        and isinstance(data.get("header"), dict)
        and isinstance(data.get("db"), str)
    ):
        return "encrypted"

    return None

def ask_save_plaintext(no_edit: bool = False) -> bool:
    """Ask whether to save a plaintext copy of an encrypted input vault."""

    root = tk.Tk()
    root.withdraw()
    try:
        root.attributes("-topmost", True)
        return messagebox.askyesno(
            "Save plaintext database",
            "The input is an encrypted Aegis vault.\n\n"
            "Would you like to save a decrypted plaintext JSON copy?\n\n"
            "The plaintext copy will contain your TOTP secrets and should "
            "be kept secure.",
            parent=root,
        )
    finally:
        root.destroy()


def ask_save_edited_plaintext() -> bool:
    """Ask whether to save a separate copy of the edited plaintext database."""

    root = tk.Tk()
    root.withdraw()
    try:
        root.attributes("-topmost", True)
        return messagebox.askyesno(
            "Save edited plaintext database",
            "Would you like to save a separate copy of the database "
            "with your edited notes?\n\n"
            "This file will contain your TOTP secrets and should be "
            "kept secure.",
            parent=root,
        )
    finally:
        root.destroy()


def normalized_base_stem(filename_stem: str) -> str:
    """Remove known input/output suffixes and collision numbers."""

    suffixes = (
        "-edited-uncrypted",
        "-encrypted-updated",
        "-decrypted",
        "-encrypted",
        "-updated",
        "-edited",
        "-plain",
    )

    stem = filename_stem

    changed = True
    while changed:
        changed = False

        for suffix in suffixes:
            pattern = re.escape(suffix) + r"(?:-\d+)?$"

            if re.search(pattern, stem, flags=re.IGNORECASE):
                stem = re.sub(
                    pattern,
                    "",
                    stem,
                    flags=re.IGNORECASE,
                )
                changed = True
                break

    return stem or "aegis-backup"

def choose_output_path(directory: str, preferred_stem: str, protected_paths=None) -> str:
    """Choose a non-conflicting JSON output path without overwriting input."""

    protected = {path.abspath(p) for p in (protected_paths or [])}
    candidate = path.join(directory, preferred_stem + ".json")
    if path.abspath(candidate) not in protected and not path.exists(candidate):
        return candidate

    number = 2
    while True:
        candidate = path.join(directory, f"{preferred_stem}-{number}.json")
        if path.abspath(candidate) not in protected and not path.exists(candidate):
            return candidate
        number += 1


def plaintext_output_path(encrypted_path: str) -> str:
    """Build a separate -decrypted.json filename beside an encrypted input."""

    directory = path.dirname(path.abspath(encrypted_path))
    stem = normalized_base_stem(path.splitext(path.basename(encrypted_path))[0])
    return choose_output_path(directory, stem + "-decrypted", [encrypted_path])


def edited_plaintext_output_path(plaintext_path: str) -> str:
    """Build the requested -edited-uncrypted.json output filename."""

    directory = path.dirname(path.abspath(plaintext_path))
    stem = normalized_base_stem(path.splitext(path.basename(plaintext_path))[0])
    return choose_output_path(directory, stem + "-edited-uncrypted", [plaintext_path])


def write_database_json(database: dict, output_path: str) -> None:
    """Write a plaintext Aegis database JSON file."""

    with io.open(output_path, "w", encoding="utf-8") as f:
        json.dump(
            database,
            f,
            indent=4,
            ensure_ascii=False,
        )


def edit_notes(entries: list) -> None:
    """
    Display existing Aegis entries and allow editing their notes.
    """

    root = tk.Tk()
    root.title("Aegis - Edit Account Notes")
    root.geometry("1000x650")

    selected_entry = {"entry": None}

    # Account list.
    left_frame = tk.Frame(root)
    left_frame.pack(side=tk.LEFT, fill=tk.Y, padx=10, pady=10)

    tk.Label(
        left_frame,
        text="Aegis Accounts",
        font=("Arial", 12, "bold"),
    ).pack(pady=5)

    account_list = tk.Listbox(
        left_frame,
        width=35,
        font=("Arial", 10),
    )
    account_list.pack(fill=tk.Y, expand=True)

    # Note editor.
    right_frame = tk.Frame(root)
    right_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=10, pady=10)

    tk.Label(
        right_frame,
        text="Existing Note (edit as required)",
        font=("Arial", 12, "bold"),
    ).pack(pady=5)

    note_editor = scrolledtext.ScrolledText(
        right_frame,
        wrap=tk.WORD,
        font=("Consolas", 11),
        width=75,
        height=30,
    )
    note_editor.pack(fill=tk.BOTH, expand=True)

    # Populate accounts.
    for entry in entries:
        issuer = entry.get("issuer", "")
        name = entry.get("name", "")

        account_list.insert(
            tk.END,
            f"{issuer} - {name}",
        )

    def load_note(event=None):
        selection = account_list.curselection()

        if not selection:
            return

        # Save currently edited note before switching accounts.
        save_current_note()

        index = selection[0]
        entry = entries[index]

        selected_entry["entry"] = entry

        note_editor.delete("1.0", tk.END)
        note_editor.insert("1.0", entry.get("note", ""))

    def save_current_note():
        entry = selected_entry["entry"]

        if entry is not None:
            entry["note"] = note_editor.get("1.0", "end-1c")

    def save_and_close():
        save_current_note()

        if messagebox.askyesno(
            "Confirm",
            "Save note changes and continue with encryption?"
        ):
            root.destroy()

    def cancel_editing():
        if messagebox.askyesno(
            "Cancel",
            "Discard note changes and cancel encryption?"
        ):
            root.destroy()
            raise SystemExit(0)

    account_list.bind("<<ListboxSelect>>", load_note)

    button_frame = tk.Frame(right_frame)
    button_frame.pack(fill=tk.X, pady=10)

    tk.Button(
        button_frame,
        text="Save & Continue",
        command=save_and_close,
    ).pack(side=tk.RIGHT, padx=5)

    tk.Button(
        button_frame,
        text="Cancel",
        command=cancel_editing,
    ).pack(side=tk.RIGHT, padx=5)

    if entries:
        account_list.selection_set(0)
        load_note()

    root.mainloop()


def _get_password(args) -> str:
    """
    Retrieve password using the following priority:

    1. --password
    2. --password-file
    3. AEGIS_DECRYPT_PASSWORD environment variable
    4. OS Credential Manager
    5. Interactive prompt
    """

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
                f"Unable to read password file "
                f"'{args.password_file}': {e}"
            ) from e

        if not password:
            raise ValueError(
                f"Password file '{args.password_file}' is empty."
            )

        return password

    # 3. AEGIS_DECRYPT_PASSWORD environment variable

    password = os.environ.get("AEGIS_DECRYPT_PASSWORD")

    if password is not None:
        print(
            "Password found in environment variable "
            "AEGIS_DECRYPT_PASSWORD."
        )
        return password

    # 4. Windows/Linux Credential Manager

    password = safe_keyring_get_password("aegis_decrypt", "vault")

    if password is not None:
        print("Password found in OS Credential Manager.")
        return password

    # 5. Interactive prompt
    return getpass.getpass("Vault password: ")


def compare_database_objects(original_db, new_db, original_label, new_label):
    """Compare decrypted databases and show concise snippets for text changes."""

    differences = []
    old_entries = original_db.get("entries", [])
    new_entries = new_db.get("entries", [])

    def entry_context(json_path):
        match = re.search(r"\$\.entries\[(\d+)\]", json_path)
        if not match:
            return None
        index = int(match.group(1))
        entry = old_entries[index] if index < len(old_entries) else {}
        if not isinstance(entry, dict):
            entry = {}
        account = entry.get("name") or "(unnamed)"
        issuer = entry.get("issuer") or ""
        return index + 1, issuer, account

    def note_snippet(old, new):
        """Return a small unified diff around changed note lines."""
        old_lines = old.splitlines() or [""]
        new_lines = new.splitlines() or [""]
        diff = list(difflib.unified_diff(
            old_lines, new_lines,
            fromfile="Original", tofile="Updated", n=2, lineterm=""
        ))
        # Omit the file headers; retain only the compact changed hunk.
        body = diff[2:]
        if len(body) > 14:
            body = body[:7] + ["... (additional changed lines omitted) ..."] + body[-7:]
        return "\n".join("      " + line for line in body)

    def compare_values(old, new, json_path="$", parent_key=""):
        sensitive = {
            "secret", "key", "salt", "nonce", "tag", "password",
            "master_key", "db", "ciphertext", "iv"
        }
        if parent_key.lower() in sensitive:
            if old != new:
                differences.append(f"{json_path}: sensitive value changed (value hidden)")
            return

        if type(old) is not type(new):
            differences.append(
                f"{json_path}: type changed ({type(old).__name__} -> {type(new).__name__})"
            )
            return

        if isinstance(old, dict):
            old_keys = set(old.keys())
            new_keys = set(new.keys())
            for key in sorted(old_keys - new_keys):
                differences.append(f"{json_path}.{key}: missing in new database")
            for key in sorted(new_keys - old_keys):
                differences.append(f"{json_path}.{key}: added in new database")
            for key in sorted(old_keys & new_keys):
                compare_values(old[key], new[key], f"{json_path}.{key}", str(key))

        elif isinstance(old, list):
            if len(old) != len(new):
                differences.append(
                    f"{json_path}: list length changed ({len(old)} -> {len(new)})"
                )
            for index, (old_item, new_item) in enumerate(zip(old, new)):
                compare_values(old_item, new_item, f"{json_path}[{index}]", parent_key)

        elif old != new:
            if parent_key.lower() == "note" and isinstance(old, str) and isinstance(new, str):
                context = entry_context(json_path)
                if context:
                    number, issuer, account = context
                    label = f"{issuer} - {account}" if issuer else account
                    details = f"  Entry   : {number}\n  Account : {label}\n  Field   : note\n"
                else:
                    details = f"  Field   : {json_path}\n"
                differences.append(
                    f"\n{details}  Changed snippet:\n{note_snippet(old, new)}"
                )
            elif isinstance(old, str) and isinstance(new, str):
                differences.append(f"{json_path}: text value changed")
            else:
                differences.append(f"{json_path}: value changed")

    print("\n" + "=" * 60)
    print("AEGIS DATABASE COMPARISON")
    print("=" * 60)
    print("Original:", original_label)
    print("New     :", new_label)

    print("\nEntry counts:")
    print("Original:", len(old_entries))
    print("New     :", len(new_entries))

    from collections import Counter
    old_uuids = Counter(
        entry.get("uuid") for entry in old_entries if isinstance(entry, dict)
    )
    new_uuids = Counter(
        entry.get("uuid") for entry in new_entries if isinstance(entry, dict)
    )

    print("\nEntry UUID comparison:")
    print("Missing in new:", sum((old_uuids - new_uuids).values()))
    print("Added in new  :", sum((new_uuids - old_uuids).values()))

    compare_values(original_db, new_db)

    print("\nDatabase comparison:")
    if not differences:
        print("PASS: Both decrypted databases are identical.")
    else:
        print(f"Found {len(differences)} difference(s):")
        for difference in differences:
            print(difference if difference.startswith("\n") else " - " + difference)

    print("=" * 60)
    return differences


def compare_vaults(original_path, new_path, password):
    """
    Decrypt and compare two encrypted Aegis vaults.
    """

    original_db = AegisDB(original_path, password).decrypt()
    new_db = AegisDB(new_path, password).decrypt()

    print("\nEncrypted file sizes:")
    print("Original:", os.path.getsize(original_path), "bytes")
    print("New     :", os.path.getsize(new_path), "bytes")

    return compare_database_objects(
        original_db,
        new_db,
        original_path,
        new_path,
    )


def compare_databases(
    original_database,
    new_encrypted_path,
    password,
    original_path="original plaintext database",
    new_path=None,
):
    """
    Compare a plaintext input database against a newly encrypted vault.
    The new vault is decrypted before comparison.
    """

    new_database = AegisDB(new_encrypted_path, password).decrypt()

    print("\nFile sizes:")
    print("Original plaintext:", os.path.getsize(original_path), "bytes")
    print("New encrypted     :", os.path.getsize(new_encrypted_path), "bytes")

    return compare_database_objects(
        original_database,
        new_database,
        original_path,
        new_path or new_encrypted_path,
    )


if __name__ == "__main__":
    try:
        main()

    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)
