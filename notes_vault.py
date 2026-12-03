import base64
import hashlib
import json
import os
import time
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import messagebox, ttk

from cryptography.fernet import Fernet, InvalidToken

#settings
vaultFile = Path.home() / ".notes_vault" / "vault.json"
autoLockSeconds = 120
minPassword = 6
maxWrongTries = 5
lockoutSeconds = 30


#turns a password into an encryption key
def makeKey(password, salt):
    rawKey = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 390000)
    return base64.urlsafe_b64encode(rawKey)


#the vault class (stores and encrypts the notes)
class Vault:
    def __init__(self):
        self.notes = []
        self.fernet = None
        self.salt = b""

    def exists(self):
        return vaultFile.exists()

    def isUnlocked(self):
        return self.fernet is not None

#makes a new empty vault
    def create(self, password):
        self.salt = os.urandom(16)
        self.fernet = Fernet(makeKey(password, self.salt))
        self.notes = []
        self.save()

#opens the vault, gives back True if the password was right
    def unlock(self, password):
        stored = json.loads(vaultFile.read_text(encoding="utf-8"))
        self.salt = base64.b64decode(stored["salt"])
        fernet = Fernet(makeKey(password, self.salt))
        try:
            decrypted = fernet.decrypt(stored["data"].encode("ascii"))
        except InvalidToken:
            return False
        self.notes = json.loads(decrypted)
        self.fernet = fernet
        return True

#forgets the key and the notes
    def lock(self):
        self.fernet = None
        self.notes = []

#encrypts the notes and saves them to the file
    def save(self):
        encrypted = self.fernet.encrypt(json.dumps(self.notes).encode("utf-8"))
        data = {
            "salt": base64.b64encode(self.salt).decode("ascii"),
            "data": encrypted.decode("ascii"),
        }
        vaultFile.parent.mkdir(exist_ok=True)
        vaultFile.write_text(json.dumps(data), encoding="utf-8")

#note functions
    def addNote(self):
        now = datetime.now().isoformat(timespec="minutes")
        note = {"title": "New note", "body": "", "created": now, "updated": now}
        self.notes.append(note)
        self.save()
        return note

    def editNote(self, note, title, body):
        if note["title"] != title or note["body"] != body:
            note["title"] = title
            note["body"] = body
            note["updated"] = datetime.now().isoformat(timespec="minutes")
            self.save()

    def deleteNote(self, note):
        self.notes.remove(note)
        self.save()

#gives back the notes that match the search, newest first
    def search(self, text):
        text = text.lower().strip()
        found = []
        for note in self.notes:
            if text in note["title"].lower() or text in note["body"].lower():
                found.append(note)
        found.sort(key=lambda note: note["updated"], reverse=True)
        return found


#the window
class NotesVaultApp:
    def __init__(self, root):
        self.root = root
        self.vault = Vault()
        self.screen = None
        self.currentNote = None
        self.shownNotes = []
        self.wrongTries = 0
        self.lockedUntil = 0
        self.lastActivity = time.time()

        root.title("Notes Vault")
        root.geometry("860x560")
        root.protocol("WM_DELETE_WINDOW", self.closeWindow)

#any key press or mouse movement resets the auto-lock timer
        for event in ("<Any-KeyPress>", "<Any-Button>", "<Motion>"):
            root.bind_all(event, self.resetTimer, add="+")

        self.showLogin()
        self.tick()

#removes the old screen and gives back a new empty one
    def newScreen(self):
        if self.screen is not None:
            self.screen.destroy()
        self.screen = ttk.Frame(self.root, padding=20)
        self.screen.pack(fill="both", expand=True)
        return self.screen

#login screen
    def showLogin(self):
        screen = self.newScreen()
        self.firstTime = not self.vault.exists()

        box = ttk.Frame(screen)
        box.place(relx=0.5, rely=0.45, anchor="center")
        ttk.Label(box, text="Secure Notes Vault", font=("Segoe UI", 20, "bold")).pack(pady=(0, 4))

        if self.firstTime:
            message = "Create a master password to get started."
        else:
            message = "Enter your master password to unlock."
        ttk.Label(box, text=message, foreground="grey").pack(pady=(0, 16))

        ttk.Label(box, text="Password").pack(anchor="w")
        self.passwordBox = ttk.Entry(box, show="*", width=32)
        self.passwordBox.pack(pady=(2, 8))
        self.passwordBox.focus_set()

#the confirm box only appears the first time
        if self.firstTime:
            ttk.Label(box, text="Confirm password").pack(anchor="w")
            self.confirmBox = ttk.Entry(box, show="*", width=32)
            self.confirmBox.pack(pady=(2, 8))
            ttk.Label(box, foreground="grey", wraplength=280,
                      text="There's no 'forgot password'. If you lose it, your notes can't be recovered.").pack()

        self.errorLabel = ttk.Label(box, text="", foreground="red")
        self.errorLabel.pack()

        if self.firstTime:
            buttonText = "Create vault"
        else:
            buttonText = "Unlock"
        ttk.Button(box, text=buttonText, command=self.loginButton).pack(pady=(8, 0), fill="x")
        self.root.bind("<Return>", lambda event: self.loginButton())

#login button function
    def loginButton(self):
        password = self.passwordBox.get()

#stop if the user is locked out for too many wrong tries
        waitTime = self.lockedUntil - time.time()
        if waitTime > 0:
            self.errorLabel.config(text=f"Too many wrong tries. Wait {int(waitTime) + 1}s.")
            return

        if self.firstTime:
            success = self.createVault(password)
        else:
            success = self.unlockVault(password)

        if success:
            self.wrongTries = 0
            self.root.unbind("<Return>")
            self.showNotes()

#makes a new vault (gives back True if it worked)
    def createVault(self, password):
        if len(password) < minPassword:
            self.errorLabel.config(text=f"Use at least {minPassword} characters.")
            return False
        if password != self.confirmBox.get():
            self.errorLabel.config(text="Passwords don't match.")
            return False
        try:
            self.vault.create(password)
        except OSError as e:
            messagebox.showerror("Error", f"Couldn't create the vault:\n{e}")
            return False
        return True

#opens the vault (gives back True if it worked)
    def unlockVault(self, password):
        try:
            correct = self.vault.unlock(password)
        except (OSError, ValueError, KeyError) as e:
            messagebox.showerror("Error", f"The vault file looks damaged:\n{e}")
            return False

        if correct:
            return True

        self.wrongTries += 1
        triesLeft = maxWrongTries - self.wrongTries
        if triesLeft <= 0:
            self.lockedUntil = time.time() + lockoutSeconds
            self.wrongTries = 0
            self.errorLabel.config(text=f"Too many wrong tries. Wait {lockoutSeconds}s.")
        else:
            self.errorLabel.config(text=f"Wrong password. {triesLeft} tries left.")
        self.passwordBox.delete(0, tk.END)
        return False

#notes screen
    def showNotes(self):
        screen = self.newScreen()
        self.currentNote = None

        topBar = ttk.Frame(screen)
        topBar.pack(fill="x", pady=(0, 10))
        ttk.Label(topBar, text="My Notes", font=("Segoe UI", 20, "bold")).pack(side="left")
        ttk.Button(topBar, text="Lock", command=self.lockButton).pack(side="right")

        main = ttk.Frame(screen)
        main.pack(fill="both", expand=True)
        self.buildLeftSide(main)
        self.buildRightSide(main)

        self.statusLabel = ttk.Label(screen, text="", foreground="grey")
        self.statusLabel.pack(anchor="w", pady=(8, 0))

#keyboard shortcuts
        self.root.bind("<Control-s>", lambda event: self.saveNote())
        self.root.bind("<Control-n>", lambda event: self.newNoteButton())

        self.setEditor(False)
        self.refreshList()

#left side (search box, list of notes, buttons)
    def buildLeftSide(self, main):
        leftSide = ttk.Frame(main, width=260)
        leftSide.pack(side="left", fill="y")
        leftSide.pack_propagate(False)

        self.searchBox = ttk.Entry(leftSide)
        self.searchBox.pack(fill="x")
        self.searchBox.bind("<KeyRelease>", lambda event: self.refreshList())
        ttk.Label(leftSide, text="Type to search titles and text", foreground="grey").pack(anchor="w", pady=(2, 6))

        self.noteList = tk.Listbox(leftSide, exportselection=False, font=("Segoe UI", 10))
        self.noteList.pack(fill="both", expand=True)
        self.noteList.bind("<<ListboxSelect>>", self.selectNote)

        buttonRow = ttk.Frame(leftSide)
        buttonRow.pack(fill="x", pady=(8, 0))
        ttk.Button(buttonRow, text="+ New note", command=self.newNoteButton).pack(side="left", expand=True, fill="x")
        ttk.Button(buttonRow, text="Delete", command=self.deleteButton).pack(side="left", padx=(6, 0))

#right side (title box, text box, save button)
    def buildRightSide(self, main):
        rightSide = ttk.Frame(main)
        rightSide.pack(side="left", fill="both", expand=True, padx=(16, 0))

        ttk.Label(rightSide, text="Title").pack(anchor="w")
        self.titleBox = ttk.Entry(rightSide, font=("Segoe UI", 12, "bold"))
        self.titleBox.pack(fill="x", pady=(2, 8))

        self.bodyBox = tk.Text(rightSide, wrap="word", font=("Segoe UI", 11), undo=True)
        self.bodyBox.pack(fill="both", expand=True)

        bottomRow = ttk.Frame(rightSide)
        bottomRow.pack(fill="x", pady=(8, 0))
        self.infoLabel = ttk.Label(bottomRow, text="", foreground="grey")
        self.infoLabel.pack(side="left")
        ttk.Button(bottomRow, text="Save", command=self.saveNote).pack(side="right")

#shows the notes that match the search
    def refreshList(self):
        self.shownNotes = self.vault.search(self.searchBox.get())
        self.noteList.delete(0, tk.END)
        for note in self.shownNotes:
            self.noteList.insert(tk.END, note["title"] or "(untitled)")

#keep the open note highlighted
        for number, note in enumerate(self.shownNotes):
            if note is self.currentNote:
                self.noteList.selection_set(number)

#turns the editor on or off
    def setEditor(self, on):
        if on:
            state = "normal"
        else:
            state = "disabled"
            self.infoLabel.config(text="Pick a note on the left or make a new one.")
        self.titleBox.config(state=state)
        self.bodyBox.config(state=state)

#puts a note into the title and text boxes
    def openNote(self, note):
        self.currentNote = note
        self.setEditor(True)
        self.titleBox.delete(0, tk.END)
        self.titleBox.insert(0, note["title"])
        self.bodyBox.delete("1.0", tk.END)
        self.bodyBox.insert("1.0", note["body"])
        created = note["created"].replace("T", " ")
        edited = note["updated"].replace("T", " ")
        self.infoLabel.config(text=f"Created {created} - Edited {edited}")

#save button function (showMessage=False means no "Saved" message)
    def saveNote(self, showMessage=True):
        if self.currentNote is None or not self.vault.isUnlocked():
            return
        title = self.titleBox.get().strip()
        body = self.bodyBox.get("1.0", "end-1c")
        try:
            self.vault.editNote(self.currentNote, title, body)
        except OSError as e:
            messagebox.showerror("Save failed", f"Couldn't save:\n{e}")
            return
        if showMessage:
            self.infoLabel.config(text="Saved (encrypted)")
        self.refreshList()

#runs when a note is clicked in the list
    def selectNote(self, event=None):
        selected = self.noteList.curselection()
        if len(selected) == 0:
            return
        note = self.shownNotes[selected[0]]
        if note is self.currentNote:
            return
        self.saveNote(showMessage=False)
        self.openNote(note)

#new note button function
    def newNoteButton(self):
        self.saveNote(showMessage=False)
        self.searchBox.delete(0, tk.END)
        note = self.vault.addNote()
        self.openNote(note)
        self.refreshList()
        self.titleBox.focus_set()
        self.titleBox.select_range(0, tk.END)

#delete button function
    def deleteButton(self):
        if self.currentNote is None:
            return
        title = self.currentNote["title"] or "(untitled)"
        if messagebox.askyesno("Delete note", f"Delete '{title}' forever?"):
            self.vault.deleteNote(self.currentNote)
            self.currentNote = None
            self.titleBox.delete(0, tk.END)
            self.bodyBox.delete("1.0", tk.END)
            self.setEditor(False)
            self.refreshList()

#lock button function
    def lockButton(self):
        if self.vault.isUnlocked():
            self.saveNote(showMessage=False)
            self.vault.lock()
        self.currentNote = None
        self.root.unbind("<Control-s>")
        self.root.unbind("<Control-n>")
        self.showLogin()

#auto-lock functions
    def resetTimer(self, event=None):
        self.lastActivity = time.time()

#tick runs every second (updates the countdown and locks when time is up)
    def tick(self):
        if self.vault.isUnlocked():
            timeLeft = autoLockSeconds - (time.time() - self.lastActivity)
            if timeLeft <= 0:
                self.lockButton()
                messagebox.showinfo("Locked", "Vault locked after 2 minutes of no activity.")
            else:
                minutes, seconds = divmod(int(timeLeft), 60)
                self.statusLabel.config(
                    text=f"{len(self.vault.notes)} encrypted note(s) - Auto-lock in {minutes}:{seconds:02d}")
        self.root.after(1000, self.tick)

#close window function (saves and locks first)
    def closeWindow(self):
        if self.vault.isUnlocked():
            self.saveNote(showMessage=False)
            self.vault.lock()
        self.root.destroy()


#start the program
root = tk.Tk()
NotesVaultApp(root)
root.mainloop()
