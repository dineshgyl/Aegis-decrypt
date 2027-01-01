# Aegis-decrypt
A backup decryptor and OTP generator for the vault of the [Aegis Authenticator](https://getaegis.app/) Android app, inspired by [asmw/andOTP-decrypt](https://github.com/asmw/andOTP-decrypt). It allows to decrypt the Aegis vault and export its values in different unencrypted formats (stdout, CSV, CSV for Keepass import, QRCodes in a PDF, Json). `qrcode` is the most suitable format for printing a paper backup. It also allows to generate TOTP codes on the fly (HOTP/Stream not supported).

:warning: The project is in active development. See below for [some ideas to implement](#Contributing). :warning:

[![](https://img.shields.io/static/v1?label=Codeberg&message=Aegis-decrypt&style=for-the-badge&logo=codeberg)](https://codeberg.org/scollovati/Aegis-decrypt)
[![](https://img.shields.io/static/v1?label=Gitlab&message=Aegis-decrypt&style=for-the-badge&logo=gitlab)](https://gitlab.com/scollovati/Aegis-decrypt)
[![](https://img.shields.io/static/v1?label=Github&message=Aegis-decrypt&style=for-the-badge&logo=github)](https://github.com/scollovati/Aegis-decrypt)

## Usage
After installing it with Poetry, run `poetry run python aegis.py -h`.

After installing it with Poetry, run `poetry run python aegis_decrypt.py -h`.

After installing it with Poetry, run `poetry run python aegis_encrypt.py -h`.


The output for `aegis.py -h`:

```
usage: aegis.exe [-h] {decrypt,d,D,encrypt,e,E} ...

Aegis vault encryption and decryption utility.

positional arguments:
  {decrypt,d,D,encrypt,e,E}
    decrypt (d, D)      Decrypt an Aegis vault.
    encrypt (e, E)      Encrypt/Update an Aegis plaintext or encrypted
                        database.

options:
  -h, --help            show this help message and exit
```


The output for `aegis_decrypt.py -h`:

```
usage: aegis_decrypt.py [-h] [--license] [--vault VAULT]
                        [--password PASSWORD | --password-file PASSWORD_FILE]
                        [--entryname ENTRYNAME] [--issuer ISSUER]
                        [--search SEARCH]
                        [--output {csv,csv_otpauth,json,otp,qrcode,stdout}]

Aegis Decrypt v0.0.9. This program comes with ABSOLUTELY NO WARRANTY. This is
free software, and you are welcome to redistribute it under certain
conditions; type 'aegis_decrypt.py --license' for details. This program
decrypts an Aegis vault and produce an output as requested. Exported and
unencrypted files are placed in a folder export/ created inside the folder
where the vault is.

options:
  -h, --help            show this help message and exit
  --license             Show license file.
  --vault VAULT         The encrypted Aegis vault file or a folder containing
                        only Aegis vault files. If it is a folder, the most
                        recent file is considered.
  --password PASSWORD   The vault password. Use it at your own risk since
                        terminal history is usually saved on the device.
  --password-file PASSWORD_FILE
                        Read the vault password from the specified file.
  --entryname ENTRYNAME
                        The name of the entry for which you want to generate
                        the output.
  --issuer ISSUER       The name of the issuer for which you want to generate
                        the output.
  --search SEARCH       Search for a string in all fields of all entries
                        including the note field.
  --output {csv,csv_otpauth,json,otp,qrcode,stdout}
                        The output format. OTP generation is supported only
                        for TOTP protocol. `qrcode` is the most suitable
                        format for printing a paper backup. Default: otp

```


The output for `aegis_encrypt.py -h`:

```
usage: aegis_encrypt.py [-h] [--license] [--plain PLAIN] [--output OUTPUT]
                        [--no-edit]
                        [--password PASSWORD | --password-file PASSWORD_FILE]

Aegis Encrypt v0.0.9. This program comes with ABSOLUTELY NO WARRANTY. This is
free software, and you are welcome to redistribute it under certain
conditions; type 'aegis_encrypt.py --license' for details. Accepts either an
encrypted Aegis vault or a plaintext Aegis database.

options:
  -h, --help            show this help message and exit
  --license             Show license file.
  --plain PLAIN, --input PLAIN
                        Input Aegis JSON file (encrypted vault or plaintext
                        database).
  --output OUTPUT       Output directory for the decrypted and newly encrypted
                        JSON files.
  --no-edit             Skip the interactive note editor.
  --password PASSWORD   The vault password. Use it at your own risk since
                        terminal history is usually saved on the device.
  --password-file PASSWORD_FILE
                        Read the vault password from the specified file.
```

## Development Setup

- Install [Poetry](https://python-poetry.org/docs/#installation)  (recommended)
- Install the package: `poetry install`
- Run the program : `poetry run python aegis_decrypt.py [args]` or `poetry run aegis_decrypt [args]`
- Update dependencies: `poetry update`
- Execute Bandit `poetry run bandit -c pyproject.toml -r .`
- Execute Black `poetry run black .`
- Execute MyPy `poetry run mypy .`
- Execute Pylint `poetry run pylint aegis_decrypt.py src/`
- Build Executable `pyinstaller --onefile aegis_decrypt.py`

## Project Management
Since this repo is spread across several remotes, it may happen that there are some pull/merge requests that need to be handled locally.
- If not already done, add the remote repository `REMOTE-URL` with a meaningful `REMOTE-NAME`: `git remote add REMOTE-NAME REMOTE-URL`
- Create a local `BRANCH-NAME` from the pull/merge request `ID`: 
  - Github or Codeberg PR: `git fetch REMOTE-NAME pull/ID/head:BRANCH-NAME`
  - Gitlab MR: `git fetch REMOTE-NAME merge_request/ID/head:BRANCH-NAME`
- Check the branch out: `git checkout BRANCH-NAME`

## Contributing
Contributions are welcome. Some ideas to implement:
- install this script as a system tool
- PDF: add page numbers; use monospace font for otpauth strings
- save and remove password from OS keychain, MacOS TouchId, ...
- cool terminal output as a nice table
- change library pyqrcode to https://github.com/lincolnloop/python-qrcode
- support for HOTP/Steam format

## Contributors
- [asmw](https://github.com/asmw): original andOTP-decrypt repository on GitHub
- [scollovati](https://gitlab.com/scollovati/): forked andOTP-decrypt and setup the Aegis-decrypt project
- [kvngvikram](https://github.com/kvngvikram)
- [combolek](https://github.com/combolek)
- [juergenhoetzel](https://github.com/juergenhoetzel)
- [dineshgyl](https://github.com/dineshgyl)

## myreadmne

```
PS C:\Users\BharatGoyal\Downloads\Python> & c:/Users/BharatGoyal/Downloads/Python/.venv/Scripts/python.exe c:/Users/BharatGoyal/Downloads/Python/Aegis-decrypt/aegis_decrypt.py --vault "C:\Users\BharatGoyal\Downloads\Python\Aegis-decrypt\aegis-backup-20251127-165400.json" --output csv --password xx

& c:/Users/BharatGoyal/Downloads/Python/.venv/Scripts/python.exe c:/Users/BharatGoyal/Downloads/Python/Aegis-decrypt/aegis_decrypt.py --vault "C:\Users\BharatGoyal\Downloads\Python\Aegis-decrypt\aegis-backup-20251127-165400.json" --output csv --password xx
  c:/Users/BharatGoyal/Downloads/Python/.venv/Scripts/python.exe c:/Users/BharatGoyal/Downloads/Python/Aegis-decrypt/aegis_decrypt.py   --password XX

pyinstaller --onefile aegis_decrypt.py        

Due to 
import importlib.metadata
VERSION = importlib.metadata.version("aegis_decrypt")

pip install -e .
python -m aegis_decrypt



Option 2: Repair the current venv

If you don't want to recreate it, reinstall PyInstaller into the active environment:

python -m pip uninstall pyinstaller
python -m pip install --force-reinstall pyinstaller

python -m PyInstaller --onefile aegis_decrypt.py


WITH UPX
winget install --id UPX.UPX


pyinstaller --clean --onefile --log-level=INFO aegis_decrypt.py

After UPX is installed and is in the path, python will compress the DLL on fly file size is small.

==================================================================================
Updates changes from master in GitHub.com

cd C:\Users\BharatGoyal\Downloads\Python\Aegis-decrypt
git status
git pull

Make changes if needed

Build the one file - 
python3 -m pip install pyinstaller

python -m PyInstaller --onefile aegis_decrypt.py
python -m PyInstaller --onefile aegis.py
pyinstaller --onefile --add-data "LICENSE;." aegis.py  ## For License

Linux:
pyinstaller --clean --onefile \
    --name Aegis \
    --add-data "LICENSE:." \
    aegis.py

    
Push changes upstream - 

git status
git diff 
git add .
git commit -m "Describe your changes"
git push
Publish the release manually

/drives/c/Users/BharatGoyal/Downloads/Python/Aegis-decrypt/aegis_decrypt.exe --search "ibm cloud"
/drives/c/Users/BharatGoyal/Downloads/Python/Aegis-decrypt/aegis.exe d --search "ibm cloud"

Requirments for packages:
cd ~/Aegis-decrypt
python3 -m pip install pipreqs
pipreqs . --force --ignore .venv,build,dist


Install:
python3 -m pip install -r requirements.txt
```
