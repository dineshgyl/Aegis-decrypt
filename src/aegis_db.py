import base64
import io
import json
import os
import uuid
import cryptography
import cryptography.exceptions
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


class AegisDB:
    """
    Class to decrypt and search inside the Aegis vault db.
    """

    def __init__(self, db_path: str, password: str):
        """
        db_path and password: used for both encryption and decryption.
        """
        self._backend = default_backend()
        self._db_path = db_path
        self._password = password.encode("utf-8")

    def encrypt(self, database: dict) -> None:
        """
        Encrypt a complete Aegis database (version 3)
        into an encrypted Aegis vault.
        """

        if not isinstance(database, dict):
            raise ValueError("Invalid Aegis database.")

        if database.get("version") != 3:
            raise ValueError("Unsupported Aegis database version.")

        entries = database.get("entries")
        groups = database.get("groups", [])

        if not isinstance(entries, list):
            raise ValueError("Invalid Aegis entries.")

        if not isinstance(groups, list):
            raise ValueError("Invalid Aegis groups.")

        # Serialize the complete database.
        payload = json.dumps(
            database,
            ensure_ascii=False
        ).encode("utf-8")

        # Generate random 256-bit master key.
        master_key = os.urandom(32)

        # Encrypt database using AES-256-GCM.
        nonce_db = os.urandom(12)

        encrypted_db = AESGCM(master_key).encrypt(
            nonce_db,
            payload,
            None
        )

        ciphertext_db = encrypted_db[:-16]
        tag_db = encrypted_db[-16:]

        # Generate password wrapping key using Scrypt.
        salt = os.urandom(32)

        n = 32768
        r = 8
        p = 1

        kdf = Scrypt(
            salt=salt,
            length=32,
            n=n,
            r=r,
            p=p,
            backend=self._backend
        )

        derived_key = kdf.derive(self._password)

        # Encrypt master key.
        nonce_key = os.urandom(12)

        encrypted_master_key = AESGCM(derived_key).encrypt(
            nonce_key,
            master_key,
            None
        )

        ciphertext_key = encrypted_master_key[:-16]
        tag_key = encrypted_master_key[-16:]

        # Construct password slot.
        slot = {
            "type": 1,
            "uuid": str(uuid.uuid4()),
            "key": ciphertext_key.hex(),
            "key_params": {
                "nonce": nonce_key.hex(),
                "tag": tag_key.hex()
            },
            "n": n,
            "r": r,
            "p": p,
            "salt": salt.hex(),
            "repaired": True,
            "is_backup": False
        }

        # Construct encrypted vault.
        vault_data = {
            "version": 1,
            "header": {
                "slots": [slot],
                "params": {
                    "nonce": nonce_db.hex(),
                    "tag": tag_db.hex()
                }
            },
            "db": base64.b64encode(
                ciphertext_db
            ).decode("utf-8")
        }

        # Write encrypted vault.
        with io.open(self._db_path, "w", encoding="utf-8") as f:
            json.dump(
                vault_data,
                f,
                indent=4,
                ensure_ascii=False
            )
    
    # decrypt the Aegis vault file to a Python object
    def decrypt(self) -> dict:
        with io.open(self._db_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        if "header" not in data:
            raise ValueError("'header' key is missing in the JSON file.")

        header = data["header"]

        # extract all password slots from the header
        if not isinstance(header["slots"], list):
            raise ValueError(
                "'slots' key must have a list as its value in the JSON file."
            )

        slots = [slot for slot in header["slots"] if slot["type"] == 1]

        # try the given password on every slot until one succeeds
        master_key = None
        for slot in slots:
            # derive a key from the given password
            kdf = Scrypt(
                salt=bytes.fromhex(slot["salt"]),
                length=32,
                n=slot["n"],
                r=slot["r"],
                p=slot["p"],
                backend=self._backend,
            )
            key = kdf.derive(self._password)

            # try to use the derived key to decrypt the master key
            cipher = AESGCM(key)
            params = slot["key_params"]
            try:
                master_key = cipher.decrypt(
                    nonce=bytes.fromhex(params["nonce"]),
                    data=bytes.fromhex(slot["key"]) + bytes.fromhex(params["tag"]),
                    associated_data=None,
                )
                break
            except cryptography.exceptions.InvalidTag:
                pass

        if master_key is None:
            raise ValueError(
                "Unable to decrypt the master key with the given password."
            )

        # decode the base64 vault contents
        content = base64.b64decode(data["db"])

        # decrypt the vault contents using the master key
        if not isinstance(header["params"], dict):
            raise ValueError(
                "'params' key must have a dict as its value in the JSON file."
            )

        params = header["params"]
        cipher = AESGCM(master_key)
        db = cipher.decrypt(
            nonce=bytes.fromhex(params["nonce"]),
            data=content + bytes.fromhex(params["tag"]),
            associated_data=None,
        )

        return json.loads(db.decode("utf-8"))

    def get_all(self) -> list:
        return self.decrypt()["entries"]

    #def get_groups(self) -> dict:
    #    return self.decrypt()["groups"]
    def get_groups(self) -> list:
        return self.decrypt()["groups"]
        
    #def get_group_by_uuid(self, uuid: str) -> str:
    #    return self.get_groups().get(uuid, "GROUP NOT FOUND")
    def get_group_by_uuid(self, uuid: str) -> str:
        for group in self.get_groups():
            if group.get("uuid") == uuid:
                return group.get("name", "GROUP NAME NOT FOUND")

        return "GROUP NOT FOUND"

    def get_by_name(self, name: str, issuer: str) -> list:
        entries_found = []

        for entry in self.get_all():
            db_name = entry.get("name", "")
            db_issuer = entry.get("issuer", "")

            # Looks also for substrings
            if (name is None or name.lower() in db_name.lower()) and (
                issuer is None or issuer.lower() in db_issuer.lower()
            ):
                entries_found.append(entry)

        return entries_found

    def search(self, search_term: str) -> list:
        """
        Search for a string in all fields of all entries including note field.
        Returns a list of entries that contain the search term (case-insensitive).
        """
        entries_found = []
        search_lower = search_term.lower()

        for entry in self.get_all():
            # Search in top-level string fields
            if (
                search_lower in entry.get("name", "").lower()
                or search_lower in entry.get("issuer", "").lower()
                or search_lower in entry.get("note", "").lower()
                or search_lower in entry.get("uuid", "").lower()
                or search_lower in entry.get("type", "").lower()
            ):
                entries_found.append(entry)
                continue

            # Search in info fields
            info = entry.get("info", {})
            if isinstance(info, dict):
                for key, value in info.items():
                    if isinstance(value, str) and search_lower in value.lower():
                        entries_found.append(entry)
                        break
                    elif (
                        isinstance(value, (int, float))
                        and search_lower in str(value).lower()
                    ):
                        entries_found.append(entry)
                        break

        return entries_found

    def get_db_path(self) -> str:
        return self._db_path
