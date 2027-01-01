"""VaultPad | Run from VaultFS with python3 vaultpad_gui.py [--demo]."""
import argparse
import os
import re
import stat
import sys
import tempfile
import uuid
from pathlib import Path
from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import (QApplication, QWidget, QHBoxLayout, QVBoxLayout,
    QLabel, QPushButton, QListWidget, QPlainTextEdit, QInputDialog,
    QMessageBox as Msg, QLineEdit, QShortcut)
from PyQt5.QtGui import QKeySequence

LIMIT = 2 * 1024 * 1024


def check_mount(path):
    if path.is_symlink():
        raise ValueError("The mount directory cannot be a symlink.")
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        left, right = line.split(" - ", 1)
        target = re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), left.split()[4])
        if target == str(path.resolve()) and right.split()[0] == "fuse.vaultfs":
            return
    raise ValueError("Waiting for a fuse.vaultfs mount.\n"
                     "Check the VaultFS binary and FUSE permissions.\n\nOr use --demo to try the editor.")


class Notes:
    """Pin the open directory so unmounting cannot redirect saves to the host."""
    def __init__(self, path, demo=False):
        if not demo:
            check_mount(path)
        self.fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        if not demo:
            try:
                check_mount(path)
            except Exception:
                os.close(self.fd)
                raise

    def close(self):
        os.close(self.fd)

    def validate(self, name):
        if (not name.lower().endswith(".txt") or name.startswith(".")
                or "/" in name or not name.isprintable() or not name[:-4].strip()):
            raise ValueError("Choose a plain .txt filename in the mount root.")

    def names(self):
        result = []
        for name in os.listdir(self.fd):
            try:
                self.validate(name)
                if stat.S_ISREG(os.stat(name, dir_fd=self.fd, follow_symlinks=False).st_mode):
                    result.append(name)
            except (ValueError, FileNotFoundError):
                continue
        return sorted(result, key=str.casefold)

    def read(self, name):
        self.validate(name)
        if not stat.S_ISREG(os.stat(name, dir_fd=self.fd, follow_symlinks=False).st_mode):
            raise ValueError("Only regular text files can be opened.")
        with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                               dir_fd=self.fd), "rb") as f:
            data = f.read(LIMIT + 1)
        if len(data) > LIMIT or b"\0" in data:
            raise ValueError("Use UTF-8 text files up to 2 MiB.")
        data.decode("utf-8")
        return data

    def save(self, name, data, original):
        self.validate(name)
        if len(data) > LIMIT or b"\0" in data:
            raise ValueError("Use UTF-8 text files up to 2 MiB.")
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
        if original is None:
            with os.fdopen(os.open(name, flags, 0o600, dir_fd=self.fd), "wb") as f:
                f.write(data)
            return
        tmp = ".vaultpad-" + uuid.uuid4().hex
        fd = os.open(tmp, flags, 0o600, dir_fd=self.fd)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            if self.read(name) != original:
                raise ValueError("This note changed outside VaultPad. Save a copy instead.")
            os.replace(tmp, name, src_dir_fd=self.fd, dst_dir_fd=self.fd)
        finally:
            try:
                os.unlink(tmp, dir_fd=self.fd)
            except FileNotFoundError:
                pass


STYLE = """
QWidget {background:#111721;color:#e4ebf6;font:14px 'DejaVu Sans'}
#rail, QListWidget, #rail QLabel {background:#182130}
#brand {font:bold 23px 'DejaVu Sans';color:#76e3c2}
#title {font:bold 19px 'DejaVu Sans'}
#small {color:#a1b1c8;font-size:12px}
#warning {color:#ffd298;background:#30271f;border-radius:7px;padding:10px}
QPushButton,QLineEdit {background:#263348;border:0;border-radius:7px;padding:10px 14px}
QPushButton:hover {background:#394c67}
QPushButton#primary {background:#70e2bf;color:#102821;font-weight:bold}
QPushButton#primary:hover {background:#9af4d8}
QListWidget {border:0;outline:0}
QListWidget::item {padding:10px;border-radius:6px}
QListWidget::item:selected {background:#294740;color:#92f3cf}
QPlainTextEdit {border:0;selection-background-color:#335e77;font:17px 'DejaVu Sans Mono'}
"""


class Editor(QWidget):
    def __init__(self, notes, demo):
        super().__init__()
        self.notes = notes
        self.resize(960, 640)
        self.setMinimumSize(760, 440)
        self.setStyleSheet(STYLE)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        rail = QWidget(objectName="rail")
        rail.setFixedWidth(230)
        layout.addWidget(rail)
        side = QVBoxLayout(rail)
        side.setContentsMargins(16, 24, 16, 18)
        side.setSpacing(15)
        side.addWidget(QLabel("VaultPad", objectName="brand"))
        side.addWidget(QLabel("VAULTFS    /    TEXT EDITOR", objectName="small"))
        side.addWidget(self.button("+   New note", self.new, True))
        self.search = QLineEdit(placeholderText="Filter notes")
        self.search.textChanged.connect(self.filter)
        side.addWidget(self.search)
        self.files = QListWidget()
        self.files.itemClicked.connect(self.load)
        self.files.itemActivated.connect(self.load)
        side.addWidget(self.files)
        side.addWidget(self.button("Refresh list", self.refresh))
        if not demo:
            side.addWidget(self.button("Lock and exit", self.close))
        main = QVBoxLayout()
        layout.addLayout(main)
        main.setContentsMargins(20, 22, 24, 16)
        main.setSpacing(16)
        bar = QHBoxLayout()
        main.addLayout(bar)
        self.title = QLabel()
        self.title.setTextFormat(Qt.PlainText)
        bar.addWidget(self.title, 1)
        self.title.setObjectName("title")
        bar.addWidget(self.button("Save a copy", lambda: self.save(True)))
        bar.addWidget(self.button("Save", self.save, True))
        main.addWidget(QLabel("Demo   /   Temporary notes disappear on exit" if demo else
            "VaultFS   /   Unlocked    •    Prototype — use test notes only.", objectName="warning"))
        self.text = QPlainTextEdit(placeholderText="Start writing…")
        main.addWidget(self.text, 1)
        self.status = QLabel(objectName="small")
        main.addWidget(self.status)
        self.text.textChanged.connect(self.update_status)
        self.text.modificationChanged.connect(self.update_status)
        for key, fn in [('Ctrl+S', self.save), ('Ctrl+Shift+S', lambda: self.save(True)),
                        ('Ctrl+N', self.new), ('Ctrl+Q', self.close), ('F5', self.refresh),
                        ('Ctrl+L', self.search.setFocus)]:
            QShortcut(QKeySequence(key), self, activated=fn)
        self.install_note(None, b"")
        self.refresh()

    def button(self, label, fn, primary=False):
        b = QPushButton(label, objectName="primary" if primary else "action")
        b.clicked.connect(lambda: fn())
        return b

    def update_status(self):
        title = self.name or "Untitled"
        dirty = self.text.document().isModified()
        self.title.setText(("• " if dirty else "") + (title if len(title)<23 else title[:19]+"…"))
        self.setWindowTitle(title + " | VaultPad")
        self.status.setText(("Unsaved changes" if dirty else ("Saved" if self.name else "New note"))
            + f"     /     {self.text.document().blockCount()} lines     /     UTF-8")

    def filter(self, query):
        for i in range(self.files.count()):
            item = self.files.item(i)
            item.setHidden(query.casefold() not in item.text().casefold())

    def select(self):
        self.files.setCurrentRow(-1)
        if self.name:
            items = self.files.findItems(self.name, Qt.MatchExactly)
            if items:
                self.files.setCurrentItem(items[0])

    def refresh(self):
        try:
            names = self.notes.names()
        except OSError as e:
            Msg.warning(self, "Cannot refresh", str(e))
            return
        self.files.clear()
        self.files.addItems(names)
        self.filter(self.search.text())
        self.select()

    def install_note(self, name, data):
        self.name, self.original = name, data if name else None
        self.newline = "\r\n" if b"\r\n" in data else "\n"
        self.text.setPlainText(data.decode("utf-8"))
        self.text.document().setModified(False)
        self.update_status()
        self.select()
        self.text.setFocus()

    def confirm(self):
        if not self.text.document().isModified():
            return True
        choice = Msg.question(self, "Unsaved changes", "Save your changes first?",
                              Msg.Save | Msg.Discard | Msg.Cancel, Msg.Save)
        return choice == Msg.Discard or (choice == Msg.Save and self.save())

    def new(self):
        if self.confirm():
            self.install_note(None, b"")

    def load(self, item):
        name = item.text()
        if not self.confirm():
            self.select()
            return
        try:
            self.install_note(name, self.notes.read(name))
        except (ValueError, OSError) as e:
            self.select()
            Msg.warning(self, "Cannot open note", str(e))

    def save(self, copy=False):
        name = self.name
        if copy or not name:
            name, accepted = QInputDialog.getText(self, "Save note", "Name for a new .txt file")
            if not accepted or not name.strip():
                return False
            name = name.strip()
            if not name.lower().endswith(".txt"):
                name += ".txt"
        elif not self.text.document().isModified():
            return True
        data = self.text.toPlainText().replace("\n", self.newline).encode()
        try:
            self.notes.save(name, data, None if copy else self.original)
        except (ValueError, OSError) as e:
            Msg.warning(self, "Could not save", str(e))
            return False
        self.name, self.original = name, data
        self.text.document().setModified(False)
        self.search.clear()
        self.refresh()
        self.update_status()
        return True

    def closeEvent(self, event):
        if self.confirm():
            event.accept()
        else:
            event.ignore()


import pty
import select
import subprocess
import termios
import time
import shutil
from PyQt5.QtWidgets import QDialog, QFileDialog

BINARY = Path(__file__).resolve().with_name("vaultfs")


class Gate(QDialog):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("VaultPad  /  VaultFS")
        self.setStyleSheet(STYLE)
        self.setMinimumWidth(460)
        area = QVBoxLayout(self)
        area.setContentsMargins(30, 28, 30, 26)
        area.setSpacing(14)
        area.addWidget(QLabel("VaultPad", objectName="brand"))
        area.addWidget(QLabel("Local notes   /   VaultFS prototype", objectName="small"))
        row = QHBoxLayout()
        area.addLayout(row)
        for label, create in [("Open existing vault", False), ("Create new vault", True)]:
            b = QPushButton(label)
            b.setAutoDefault(False)
            b.clicked.connect(lambda _, create=create: self.choose(create))
            row.addWidget(b)
        self.path = None
        self.create = False
        self.location = QLabel("Choose a vault folder to get started.", objectName="small")
        self.location.setTextFormat(Qt.PlainText)
        self.location.setWordWrap(True)
        area.addWidget(self.location)
        self.password = QLineEdit(placeholderText="Password", echoMode=QLineEdit.Password)
        self.repeat = QLineEdit(placeholderText="Confirm password", echoMode=QLineEdit.Password)
        area.addWidget(self.password)
        area.addWidget(self.repeat)
        self.repeat.hide()
        self.go = QPushButton("Unlock", objectName="primary")
        self.go.setDefault(True)
        self.go.setEnabled(False)
        self.go.clicked.connect(self.accept)
        area.addWidget(self.go)

    def choose(self, create):
        folder = QFileDialog.getExistingDirectory(
            self, "Choose parent folder" if create else "Choose folder containing metadata.bin",
            str(Path.home()))
        if not folder:
            return
        path = Path(folder)
        if create:
            name, ok = QInputDialog.getText(self, "Create a vault", "New folder name")
            if not ok:
                return
            name = name.strip()
            if not name or name in (".", "..") or "/" in name or os.path.lexists(path / name):
                Msg.warning(self, "Choose another name", "Enter a new, unused folder name.")
                return
            path /= name
        elif (not (path / "metadata.bin").is_file() or not (path / "data").is_dir()
              or any((path / part).is_symlink() for part in ("metadata.bin", "data"))):
            Msg.warning(self, "Invalid vault", "Choose a vault containing metadata.bin and data/.")
            return
        self.path, self.create = path, create
        self.location.setText(str(path))
        self.password.clear()
        self.repeat.clear()
        self.repeat.setVisible(create)
        self.go.setText("Create and unlock" if create else "Unlock")
        self.go.setEnabled(True)
        self.password.setFocus()

    def accept(self):
        if self.path is None:
            return
        p = self.password.text()
        if not p.isprintable() or not 1 <= len(p.encode()) <= 254:
            Msg.warning(self, "Password", "Use 1–254 UTF-8 bytes without control characters.")
        elif self.create and p != self.repeat.text():
            Msg.warning(self, "Password", "The passwords differ.")
        else:
            super().accept()


def start(args, secret, prompts):
    # read_password() uses tcgetattr and TCSAFLUSH. Wait for each prompt
    # after echo is disabled. No password in arguments or environment.
    master, slave = pty.openpty()
    child = None
    try:
        child = subprocess.Popen([str(BINARY), *args], stdin=slave, stdout=slave,
                                 stderr=slave, start_new_session=True)
        for _ in range(prompts):
            pending = b""
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                if child.poll() is not None:
                    raise RuntimeError("VaultFS exited before prompting. Check the folder and permissions.")
                if select.select([master], [], [], 0.1)[0]:
                    pending = (pending + os.read(master, 1024))[-4096:]
                    if (b"password" in pending.lower() and
                            not termios.tcgetattr(slave)[3] & termios.ECHO):
                        if os.write(master, secret) != len(secret):
                            raise RuntimeError("Password input interrupted.")
                        break
            else:
                raise RuntimeError("Timed out waiting for the VaultFS password prompt.")
        return child, master
    except BaseException:
        if child is not None and child.poll() is None:
            child.terminate()
            child.wait()
        os.close(master)
        raise
    finally:
        os.close(slave)


def initialize(path, secret):
    child, master = start(["init", path], secret, 2)
    try:
        if child.wait(timeout=30):
            raise RuntimeError("Creation failed. Check the folder and write permissions.")
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait()
        os.close(master)


def unlock(path, mount, secret):
    child, master = start(["mount", path, mount, "-f", "-s"], secret, 1)
    try:
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            if child.poll() is not None:
                raise RuntimeError("Unlock failed. Check the password and whether this vault is already mounted.")
            try:
                check_mount(mount)
            except ValueError:
                time.sleep(0.08)
                continue
            notes = Notes(mount)
            if child.poll() is not None:
                notes.close()
                raise RuntimeError("VaultFS stopped during startup.")
            return notes, child, master
        raise RuntimeError("Timed out waiting for the mount.")
    except BaseException:
        if child.poll() is None:
            child.terminate()
            child.wait()
        os.close(master)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true")
    args = parser.parse_args()
    app = QApplication(sys.argv[:1])
    app.setStyle("Fusion")
    app.setQuitOnLastWindowClosed(False)
    if args.demo:
        with tempfile.TemporaryDirectory() as tmp:
            notes = Notes(Path(tmp), True)
            try:
                notes.save("Welcome.txt", b"Hello Mark!\n\nCtrl+N creates a note. Ctrl+S saves it.", None)
                window = Editor(notes, True)
                window.load(window.files.item(0))
                app.setQuitOnLastWindowClosed(True)
                window.show()
                return app.exec_()
            finally:
                notes.close()
    if not os.access(BINARY, os.X_OK) or not shutil.which("fusermount3"):
        Msg.warning(None, "Missing dependency", "Build vaultfs beside this script and install fuse3.")
        return 1
    # Never recursively remove a mountpoint, even if unmount fails.
    mount = Path(tempfile.mkdtemp(prefix="vaultpad-", dir="/tmp"))
    try:
        gate = Gate()
        while True:
            if not gate.exec_():
                return 0
            secret = bytearray(gate.password.text(), "utf8")
            secret.append(10)
            gate.password.clear()
            gate.repeat.clear()
            try:
                if gate.create:
                    initialize(gate.path, secret)
                    gate.create = False
                    gate.repeat.hide()
                    gate.go.setText("Unlock")
                notes, child, master = unlock(gate.path, mount, secret)
                break
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
                Msg.warning(None, "VaultPad", str(exc))
            finally:
                secret[:] = bytes(len(secret))
        try:
            window = Editor(notes, False)
            app.setQuitOnLastWindowClosed(True)
            window.show()
            status = app.exec_()
        finally:
            notes.close()
            try:
                if os.path.ismount(mount):
                    subprocess.run(["fusermount3", "-u", mount], timeout=8, check=False)
                child.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
            finally:
                os.close(master)
            if os.path.ismount(mount) or child.poll() is None:
                Msg.critical(None, "Lock incomplete", f"Check the mount and run fusermount3 -u {mount}")
                return 1
        return status
    finally:
        try:
            mount.rmdir()
        except OSError:
            pass


if __name__ == "__main__":
    sys.exit(main())
