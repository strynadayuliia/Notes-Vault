# Notes-Vault
A simple desktop app for writing private notes, built with Python and Tkinter.
Notes are saved encrypted on your own computer

## How it works
1. Create a master password (at least 6 characters)
2. Click **+ New note**, write, then click **Save**
3. Use the search box to find notes by title or text
4. Click **Lock** when you're done, then enter your password to get back in

## Features
- Notes encrypted with Fernet, using a key derived from your password (PBKDF2)
- Auto-locks after 2 minutes of inactivity
- 30 second lockout after 5 wrong passwords
- Saves your open note when you switch notes, lock or close the app
- Shortcuts: Ctrl+S to save, Ctrl+N for a new note

## Installation
1. Install Python 3.8 or newer
2. Click **Code**, then **Download ZIP**, and unzip it
3. Open a terminal in the unzipped folder and run:
- pip install cryptography
- python notes_vault.py

- On Mac or Linux, use 'pip3' and 'python3'

## Where notes are stored
In '.notes_vault/vault.json' inside your home folder.

## Limitations
- There is no password recovery. If you forget it, your notes are lost
- The wrong-password lockout resets when the app is restarted
- This is a learning project and has not been security audited
