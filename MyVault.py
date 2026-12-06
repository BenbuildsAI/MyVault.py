"""MyVault — encrypted, local-only terminal notebook. Python 3.9+."""
import argparse
import base64
import fcntl
import json
import os
from pathlib import Path
import secrets
import string
import subprocess
import tempfile
import time

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from textual.app import App, ComposeResult
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.screen import Screen, ModalScreen
from textual.widgets import Button, Footer, Header, Input, Label, ListItem, ListView, Static, TextArea


class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.cipher = None
        self.salt = None
        self.entries = []

    @staticmethod
    def derive(password, salt):
        key = Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(password.encode())
        return Fernet(base64.urlsafe_b64encode(key))

    def open(self, password):
        raw = json.loads(self.path.read_text())
        if raw.get('version') != 1:
            raise ValueError('Unsupported vault format.')
        salt = base64.b64decode(raw['salt'], validate=True)
        if len(salt) != 16:
            raise ValueError('Invalid vault format.')
        cipher = self.derive(password, salt)
        entries = json.loads(cipher.decrypt(raw['data'].encode()))
        if not isinstance(entries, list) or any(
            not isinstance(e, dict) or any(not isinstance(e.get(k), str)
            for k in ('id', 'name', 'username', 'password', 'notes')) for e in entries
        ):
            raise ValueError('Invalid vault contents.')
        self.cipher, self.salt, self.entries = cipher, salt, entries

    def create(self, password):
        if self.path.exists():
            raise ValueError('A vault already exists. Restart to unlock it.')
        self.salt = os.urandom(16)
        self.cipher = self.derive(password, self.salt)
        self.save([])

    def save(self, entries):
        token = self.cipher.encrypt(json.dumps(entries).encode()).decode()
        payload = json.dumps({'version': 1, 'salt': base64.b64encode(self.salt).decode(), 'data': token})
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, temp = tempfile.mkstemp(prefix='.myvault-', dir=self.path.parent)
        try:
            with os.fdopen(fd, 'w') as file:
                file.write(payload)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temp, self.path)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)
        self.entries = entries

    def change_password(self, current, new):
        if self.cipher is None:
            raise ValueError('Unlock the vault first.')
        if len(new) < 12:
            raise ValueError('Use at least 12 characters for the new password.')
        if current == new:
            raise ValueError('Choose a different new password.')
        replacement = Store(self.path)
        replacement.open(current)
        replacement.salt = os.urandom(16)
        replacement.cipher = self.derive(new, replacement.salt)
        replacement.save(replacement.entries)
        # Only change the active session key after the atomic save succeeds.
        self.cipher, self.salt = replacement.cipher, replacement.salt
        self.entries = replacement.entries

    def lock(self):
        self.entries = []
        self.cipher = self.salt = None


class Confirm(ModalScreen):
    def compose(self):
        with Vertical(id='confirm-box'):
            yield Static('Delete this entry?', classes='section-title')
            yield Static('This removes the saved entry from this vault.')
            with Horizontal(classes='buttons'):
                yield Button('Cancel', id='cancel')
                yield Button('Delete entry', id='confirm-delete', variant='error')

    def on_button_pressed(self, event):
        self.dismiss(event.button.id == 'confirm-delete')


class ChangePassword(ModalScreen):
    BINDINGS = [('escape', 'cancel', 'Cancel')]

    def compose(self):
        with VerticalScroll(id='password-box'):
            yield Static('Change master password', classes='section-title')
            yield Input(placeholder='Current master password', password=True, id='current-master')
            yield Input(placeholder='New master password (12+ characters)', password=True, id='new-master')
            yield Input(placeholder='Confirm new master password', password=True, id='repeat-master')
            yield Static('Saved entries stay intact. Remember your new password; there is no reset.', classes='muted')
            yield Static('', id='change-error', markup=False)
            with Horizontal(classes='buttons'):
                yield Button('Cancel', id='cancel-change')
                yield Button('Change password', id='apply-change', variant='primary')

    def on_mount(self):
        self.query_one('#current-master', Input).focus()

    def clear_fields(self):
        for field in self.query(Input):
            field.value = ''

    def action_cancel(self):
        self.clear_fields()
        self.dismiss()

    def on_input_changed(self):
        self.app.touch()

    def on_input_submitted(self):
        self.apply_change()

    def on_button_pressed(self, event):
        event.stop()
        self.app.touch()
        if event.button.id == 'cancel-change':
            self.action_cancel()
        elif event.button.id == 'apply-change':
            self.apply_change()

    def apply_change(self):
        self.app.touch()
        current = self.query_one('#current-master', Input).value
        new = self.query_one('#new-master', Input).value
        error = self.query_one('#change-error', Static)
        if new != self.query_one('#repeat-master', Input).value:
            error.update('The new passwords do not match.')
            return
        try:
            self.app.store.change_password(current, new)
        except InvalidToken:
            error.update('Current password is incorrect, or the vault is damaged.')
            return
        except ValueError as exc:
            error.update(str(exc))
            return
        except (OSError, KeyError, TypeError, AttributeError):
            error.update('Could not update the vault. Your password was not changed.')
            return
        self.clear_fields()
        self.dismiss()
        self.app.notify('Master password changed. Use the new password next time.')


class Login(Screen):
    def compose(self):
        self.creating = not self.app.store.path.exists()
        with Container(id='login-card'):
            yield Static('M Y V A U L T', id='brand')
            yield Static('A private place for your passwords.', classes='muted')
            yield Static('Create your vault' if self.creating else 'Welcome back', classes='section-title')
            yield Input(placeholder='Master passphrase', password=True, id='master')
            if self.creating:
                yield Input(placeholder='Confirm master passphrase', password=True, id='confirmation')
                yield Static('Use 12+ characters. There is no password reset.', classes='muted')
            yield Static('', id='login-error', markup=False)
            yield Button('Create vault' if self.creating else 'Unlock vault', id='unlock', variant='primary')
            yield Static('LOCAL STORAGE  /  ENCRYPTED  /  YOURS', classes='tagline')
        yield Footer()

    def on_mount(self):
        self.query_one('#master', Input).focus()

    def on_input_submitted(self):
        self.unlock()

    def on_button_pressed(self, event):
        if event.button.id == 'unlock':
            self.unlock()

    def unlock(self):
        password = self.query_one('#master', Input).value
        error = self.query_one('#login-error', Static)
        if self.creating:
            if len(password) < 12:
                error.update('Choose a passphrase with at least 12 characters.')
                return
            if password != self.query_one('#confirmation', Input).value:
                error.update('The passphrases do not match.')
                return
        try:
            if self.creating:
                self.app.store.create(password)
            else:
                self.app.store.open(password)
        except InvalidToken:
            error.update('Wrong passphrase, or the vault has been damaged.')
            self.query_one('#master', Input).value = ''
            return
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            error.update('Could not read or save this vault. Its file was not reset.')
            return
        for field in self.query(Input):
            field.value = ''
        self.app.touch()
        self.app.switch_screen(VaultScreen())


class VaultScreen(Screen):
    def compose(self):
        self.current_id = None
        self.reveal_timer = None
        yield Header(show_clock=True)
        with Horizontal(id='workspace'):
            with Vertical(id='sidebar'):
                yield Static('YOUR VAULT', classes='section-title')
                yield Input(placeholder='Search entries…', id='search')
                yield ListView(id='entries')
                yield Button('+ New entry', id='new', variant='primary')
                yield Button('Lock vault', id='lock')
                yield Button('Change password', id='change-password', disabled=self.app.demo)
            with VerticalScroll(id='editor'):
                yield Static('Your private notebook', id='editor-title', classes='section-title', markup=False)
                yield Static('Select an entry or create one. Save applies your changes.', classes='muted')
                yield Label('NAME')
                yield Input(placeholder='Email, Wi-Fi, a secret note…', id='name')
                yield Label('USERNAME / EMAIL')
                yield Input(placeholder='Optional', id='username')
                yield Label('PASSWORD / CODE')
                yield Input(placeholder='Stored encrypted', password=True, id='password')
                with Horizontal(classes='buttons'):
                    yield Button('Reveal for 10s', id='reveal')
                    yield Button('Generate password', id='generate')
                with Horizontal(classes='buttons'):
                    yield Button('Copy password', id='copy-password')
                    yield Button('Copy username', id='copy-username')
                yield Label('NOTES')
                yield TextArea(id='notes')
                with Horizontal(classes='buttons'):
                    yield Button('Save entry', id='save', variant='primary')
                    yield Button('Delete', id='delete', variant='error')
                yield Static('Locks after 5 minutes without activity.', classes='muted')
        yield Footer()

    async def on_mount(self):
        await self.refresh_entries()

    async def refresh_entries(self):
        query = self.query_one('#search', Input).value.casefold()
        listing = self.query_one('#entries', ListView)
        await listing.clear()
        for entry in sorted(self.app.store.entries, key=lambda e: e['name'].casefold()):
            if query in entry['name'].casefold() or query in entry['username'].casefold():
                item = ListItem(Label(entry['name'], markup=False))
                item.entry_id = entry['id']
                await listing.append(item)

    def hide_password(self):
        if self.reveal_timer:
            self.reveal_timer.stop()
            self.reveal_timer = None
        self.query_one('#password', Input).password = True

    def load_entry(self, entry=None):
        self.hide_password()
        entry = entry or {}
        self.current_id = entry.get('id')
        for field in ('name', 'username', 'password'):
            self.query_one('#' + field, Input).value = entry.get(field, '')
        self.query_one('#notes', TextArea).load_text(entry.get('notes', ''))
        self.query_one('#editor-title', Static).update(entry.get('name', 'New entry'))

    def on_list_view_selected(self, event):
        self.app.touch()
        entry = next((e for e in self.app.store.entries if e['id'] == event.item.entry_id), None)
        self.load_entry(entry)

    async def on_input_changed(self, event):
        self.app.touch()
        if event.input.id == 'search':
            await self.refresh_entries()

    def on_text_area_changed(self):
        self.app.touch()

    async def commit(self, entries):
        try:
            if self.app.demo:
                self.app.store.entries = entries
            else:
                self.app.store.save(entries)
        except OSError:
            self.notify('Could not save. Your previous saved entries are unchanged.', severity='error')
            return False
        await self.refresh_entries()
        return True

    async def delete_confirmed(self, confirmed):
        if confirmed:
            if await self.commit([e for e in self.app.store.entries if e['id'] != self.current_id]):
                self.load_entry()
                self.notify('Entry deleted')

    async def on_button_pressed(self, event):
        self.app.touch()
        action = event.button.id
        if action == 'new':
            self.load_entry()
            self.query_one('#name', Input).focus()
        elif action == 'lock':
            self.app.action_lock()
        elif action == 'change-password' and not self.app.demo:
            self.hide_password()
            self.app.push_screen(ChangePassword())
        elif action in ('copy-password', 'copy-username'):
            field = action.removeprefix('copy-')
            value = self.query_one('#' + field, Input).value
            if not value:
                self.notify('There is no ' + field + ' to copy.', severity='warning')
                return
            try:
                subprocess.run(['/usr/bin/pbcopy'], input=value.encode('utf-8'),
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               check=True, timeout=2)
            except (OSError, subprocess.SubprocessError):
                self.notify('Could not access the Mac clipboard. Please try again.', severity='error')
                return
            self.notify(field.capitalize() + ' copied. Paste with Command+V.')
        elif action == 'reveal':
            self.hide_password()
            self.query_one('#password', Input).password = False
            self.reveal_timer = self.set_timer(10, self.hide_password)
        elif action == 'generate':
            self.hide_password()
            alphabet = string.ascii_letters + string.digits + '!@#$%&*-_'
            self.query_one('#password', Input).value = ''.join(secrets.choice(alphabet) for _ in range(24))
            self.notify('Generated. Save the entry to keep it.')
        elif action == 'save':
            entry = {field: self.query_one('#' + field, Input).value for field in ('name', 'username', 'password')}
            entry['name'] = entry['name'].strip()
            if not entry['name']:
                self.notify('Give this entry a name.', severity='warning')
                return
            entry['id'] = self.current_id or secrets.token_hex(16)
            entry['notes'] = self.query_one('#notes', TextArea).text
            updated = [e for e in self.app.store.entries if e['id'] != entry['id']] + [entry]
            if await self.commit(updated):
                self.load_entry(entry)
                self.notify('Saved in demo memory' if self.app.demo else 'Encrypted and saved')
        elif action == 'delete' and self.current_id:
            self.app.push_screen(Confirm(), self.delete_confirmed)

    def on_unmount(self):
        if self.reveal_timer:
            self.reveal_timer.stop()


class MyVault(App):
    TITLE = 'MyVault'
    SUB_TITLE = 'Your private space'
    BINDINGS = [('ctrl+l', 'lock', 'Lock'), ('ctrl+q', 'quit', 'Quit')]
    CSS = '''
    Screen { background: #0b111b; color: #e3edf6; }
    Header { background: #121e2d; color: #70e1c5; }
    Footer { background: #121e2d; }
    Login { align: center middle; }
    #login-card { width: 64; height: auto; padding: 2 4; border: round #397267; background: #121e2d; }
    #brand { color: #79e8cc; text-style: bold; text-align: center; margin: 1 0; }
    .muted { color: #91a3b8; height: auto; margin-bottom: 1; }
    .section-title { text-style: bold; color: #e3edf6; height: auto; margin: 1 0; }
    .tagline { color: #79e8cc; text-align: center; margin-top: 1; }
    #login-error { color: #ffadad; height: auto; min-height: 1; }
    #unlock { width: 100%; margin-top: 1; }
    Input { background: #0b1420; border: tall #294457; margin-bottom: 1; }
    Input:focus { border: tall #70e1c5; }
    Button { background: #223347; border: none; margin-right: 1; }
    Button.-primary { background: #70e1c5; color: #0b111b; text-style: bold; }
    Button.-error { background: #442b38; color: #ffc3c9; }
    #workspace { height: 1fr; }
    #sidebar { width: 30; padding: 1 2; border-right: solid #294457; background: #101a28; }
    #sidebar Button { width: 100%; margin-top: 1; }
    #entries { height: 1fr; background: #101a28; }
    #entries ListItem { height: 1; min-height: 1; padding: 0 1; margin: 0; }
    #entries ListItem Label { height: 1; margin: 0; padding: 0; }
    ListItem.--highlight { background: #254c4b; }
    #editor { padding: 1 3; width: 1fr; }
    Label { color: #91a3b8; margin-top: 1; }
    .buttons { height: 3; margin-bottom: 1; }
    #notes { height: 7; background: #0b1420; border: round #294457; margin-bottom: 1; }
    Confirm { align: center middle; background: #000000 65%; }
    ChangePassword { align: center middle; background: #000000 65%; }
    #password-box { width: 64; max-width: 100%; height: auto; max-height: 100%; background: #121e2d; padding: 1 2; border: round #70e1c5; }
    #change-error { color: #ffadad; height: auto; min-height: 1; }
    #confirm-box { width: 54; height: auto; background: #121e2d; padding: 2; border: round #70e1c5; }
    '''

    def __init__(self, path, demo=False):
        super().__init__()
        self.store = Store(path)
        self.demo = demo
        self.last_activity = time.monotonic()

    def on_mount(self):
        if self.demo:
            self.sub_title = 'DEMO · sample data · nothing saved'
            self.store.entries = [
                {'id': '1', 'name': 'Personal email', 'username': 'alex@example.com', 'password': 'Demo-only-password!', 'notes': 'Sample entry. This demo never writes passwords to disk.'},
                {'id': '2', 'name': 'Home Wi-Fi', 'username': 'My home network', 'password': 'Demo-network-code', 'notes': 'Keep network details and recovery notes together.'},
            ]
            self.push_screen(VaultScreen())
        else:
            self.push_screen(Login())
        self.set_interval(5, self.check_vault_timeout)

    def touch(self):
        self.last_activity = time.monotonic()

    def on_key(self):
        self.touch()

    def on_mouse_down(self):
        self.touch()

    def check_vault_timeout(self):
        if not self.demo and self.store.cipher and time.monotonic() - self.last_activity >= 300:
            self.action_lock()

    def action_lock(self):
        if self.demo:
            self.exit()
            return
        if isinstance(self.screen, Login):
            return
        if isinstance(self.screen, ChangePassword):
            self.screen.clear_fields()
        if isinstance(self.screen, (Confirm, ChangePassword)):
            self.pop_screen()
        self.store.lock()
        self.switch_screen(Login())



def _run_myvault_terminal(app):
    """Release the vault lock even if the terminal disappears unexpectedly."""
    import select
    import sys
    import threading

    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print('Open MyVault from an interactive terminal.')
        return

    stopped = threading.Event()
    poller = select.poll()
    disconnected = select.POLLHUP | select.POLLERR | select.POLLNVAL
    # Watch for disconnection only. Do not consume keyboard input.
    poller.register(sys.stdin.fileno(), disconnected)

    def watch_terminal():
        while not stopped.is_set():
            if any(flags & disconnected for _, flags in poller.poll(250)):
                # A disconnected terminal cannot be restored by Textual. Exit
                # without terminal cleanup, releasing flock through the OS.
                # Saved entries already use encrypted, atomic file replacement.
                os._exit(0)

    watcher = threading.Thread(target=watch_terminal, name='myvault-terminal-watch', daemon=True)
    watcher.start()
    try:
        app.run()
    finally:
        stopped.set()
        watcher.join(timeout=1)


def main():
    parser = argparse.ArgumentParser(description='MyVault — your encrypted terminal notebook')
    parser.add_argument('--demo', action='store_true', help='Sample data only; never reads or writes your vault')
    args = parser.parse_args()
    path = Path.home() / 'Library' / 'Application Support' / 'MyVault' / 'passwords.vault'
    if args.demo:
        _run_myvault_terminal(MyVault(path, demo=True))
        return
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with open(path.parent / '.session.lock', 'a') as lock:
        os.chmod(lock.name, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print('MyVault is already open. Close its other window first.')
            return
        _run_myvault_terminal(MyVault(path))


if __name__ == '__main__':
    main()
