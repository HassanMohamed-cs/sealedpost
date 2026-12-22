"""The two-panel chat window: conversation list on the left, chat on the right."""

import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone

from PySide6.QtCore import QPoint, QSize, Qt, QTimer, Signal
from PySide6.QtWidgets import (QApplication, QDialog, QHBoxLayout, QLabel, QLineEdit,
                               QListWidget, QListWidgetItem, QMainWindow, QMenu, QMessageBox,
                               QPushButton, QScrollArea, QStackedWidget, QToolButton,
                               QVBoxLayout, QWidget)

import requests

import algorithms
from ca import x509

from ..api import Api, ApiError, normalize_url
from ..connection import Connection
from ..discovery import find_servers
from ..engine import CertificateError, CryptoEngine
from ..store import LocalStore, save_settings
from . import icons
from .widgets import (Avatar, ConversationItem, DateSeparator, ElidedLabel, MessageRow,
                      date_label, list_time, parse_time, restyle, round_button)

GROUP_GAP = timedelta(minutes=5)  # messages closer than this share one header


def _err(e: Exception) -> str:
    return str(e) or type(e).__name__


def wire_tooltip(msg: dict) -> str:
    payload = msg.get("payload", "")
    if len(payload) > 300:
        payload = payload[:300] + "…"
    return f"Scheme: {msg.get('algorithm')}\nSent over the network as:\n{payload}"


# ---------------------------------------------------------------- new chat dialog

class NewChatDialog(QDialog):
    def __init__(self, users: dict, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("New chat")
        self.resize(380, 480)
        self.selected: str | None = None
        self.users = users

        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 16, 16, 16)
        title = QLabel("Start a new chat")
        title.setObjectName("chatName")
        lay.addWidget(title)
        self.search = QLineEdit()
        self.search.setObjectName("search")
        self.search.setPlaceholderText("Search people…")
        self.search.textChanged.connect(self._fill)
        lay.addWidget(self.search)
        self.list = QListWidget()
        self.list.setObjectName("convList")
        self.list.itemClicked.connect(self._pick)
        lay.addWidget(self.list, 1)
        self._fill()

    def _fill(self) -> None:
        q = self.search.text().strip().lower()
        self.list.clear()
        people = sorted(self.users.items(), key=lambda kv: kv[1]["display_name"].lower())
        for username, u in people:
            if q and q not in username and q not in u["display_name"].lower():
                continue
            item = QListWidgetItem()
            item.setData(Qt.UserRole, username)
            item.setSizeHint(QSize(0, ConversationItem.HEIGHT))
            w = ConversationItem(username, u["display_name"])
            w.set_state(online=u["online"], preview=f"@{username}",
                        time_text="Online" if u["online"] else "", unread=0,
                        typing=False, last_mine=False, last_read=False)
            self.list.addItem(item)
            self.list.setItemWidget(item, w)
        if self.list.count() == 0:
            item = QListWidgetItem("No other users yet. Ask someone to sign up.")
            item.setFlags(Qt.NoItemFlags)
            self.list.addItem(item)

    def _pick(self, item: QListWidgetItem) -> None:
        if item.data(Qt.UserRole):
            self.selected = item.data(Qt.UserRole)
            self.accept()


# ---------------------------------------------------------------- main window

class ChatWindow(QMainWindow):
    logged_out = Signal()
    _posted = Signal(str, str, str, object)  # result of POST /messages: client_id, peer, text, message or error
    _server_found = Signal(list)  # result of a network search after the server stopped answering

    def __init__(self, api: Api, user: dict, store: LocalStore) -> None:
        super().__init__()
        self.api = api
        self.me: str = user["username"]
        self.my_name: str = user["display_name"]
        self.setWindowTitle(f"SealedPost - {self.my_name}")
        self.resize(1120, 740)
        self.setMinimumSize(820, 520)

        self.encryption = api.encryption  # set by the admin for everyone; updated live
        self.store = store
        self.conn = Connection(api.ws_url, self)
        self.engine = CryptoEngine(api, self.store, self.me)

        self.users: dict[str, dict] = {}          # username -> {display_name, online}
        self.convs: dict[str, dict] = {}          # peer -> {"last": msg | None, "unread": int}
        self.typing: dict[str, QTimer] = {}       # peer -> timer that clears "Typing…"
        self.current: str | None = None
        self.pending: dict[str, MessageRow] = {}  # client_id -> row still waiting for the server
        self._my_posts: set[str] = set()          # client_ids sent from this window
        self._handled_handshakes: set[int] = set()
        self._sender = ThreadPoolExecutor(max_workers=1)  # one at a time, so messages stay in order
        self._sender_http = requests.Session()
        self.rows: dict[int, MessageRow] = {}     # message id -> row (open chat only)
        self._last_date: date | None = None
        self._last_group: tuple[str, datetime] | None = None
        self._last_typing_sent = 0.0
        self._at_bottom = True
        self._was_connected = False
        self._has_failed_rows = False  # a message in the open chat could not be decrypted

        self._build_ui()

        self.conn.event.connect(self.on_event)
        self.conn.status_changed.connect(self.on_connection)
        self.conn.session_ended.connect(self.on_session_ended)
        self.conn.unreachable.connect(self.look_for_server)
        self._server_found.connect(self._on_server_found)
        self._posted.connect(self._on_posted)
        self._searching = False
        self._last_search = 0.0

        self.engine.setup_identity()   # RSA key + certificate from the CA
        self._renewal = QTimer(self, interval=6 * 3600 * 1000)  # renews the certificate when it is due
        self._renewal.timeout.connect(self.engine.setup_identity)
        self._renewal.start()
        self.refresh_all()
        self.conn.open()

    # ================================================================ UI construction
    def _build_ui(self) -> None:
        root = QWidget()
        h = QHBoxLayout(root)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(0)
        h.addWidget(self._build_sidebar())
        h.addWidget(self._build_chat_area(), 1)
        self.setCentralWidget(root)

    def _build_sidebar(self) -> QWidget:
        side = QWidget()
        side.setObjectName("sidebar")
        side.setAttribute(Qt.WA_StyledBackground)
        side.setFixedWidth(350)
        v = QVBoxLayout(side)
        v.setContentsMargins(16, 20, 12, 0)
        v.setSpacing(8)

        top = QHBoxLayout()
        title = QLabel("Messages")
        title.setObjectName("sidebarTitle")
        top.addWidget(title)
        top.addStretch()
        new_btn = round_button(icons.pencil(), "New chat")
        new_btn.clicked.connect(self.new_chat)
        self.search_btn = round_button(icons.search(), "Search")
        self.search_btn.setCheckable(True)
        self.search_btn.toggled.connect(self._toggle_search)
        top.addWidget(new_btn)
        top.addWidget(self.search_btn)
        v.addLayout(top)

        self.search = QLineEdit()
        self.search.setObjectName("search")
        self.search.setPlaceholderText("Search chats…")
        self.search.textChanged.connect(self.rebuild_list)
        self.search.hide()
        v.addWidget(self.search)

        self.list = QListWidget()
        self.list.setObjectName("convList")
        self.list.setVerticalScrollMode(QListWidget.ScrollPerPixel)
        self.list.itemClicked.connect(lambda it: it.data(Qt.UserRole) and self.open_chat(it.data(Qt.UserRole)))
        self.list.setContextMenuPolicy(Qt.CustomContextMenu)
        self.list.customContextMenuRequested.connect(self._list_menu)
        v.addWidget(self.list, 1)

        me_bar = QWidget()
        me_bar.setObjectName("meBar")
        me_bar.setAttribute(Qt.WA_StyledBackground)
        mb = QHBoxLayout(me_bar)
        mb.setContentsMargins(4, 12, 4, 14)
        mb.setSpacing(10)
        self.me_avatar = Avatar(self.my_name, self.me, 38)
        mb.addWidget(self.me_avatar)
        col = QVBoxLayout()
        col.setSpacing(1)
        name = QLabel(self.my_name)
        name.setObjectName("meName")
        self.me_status = QLabel("Connecting…")
        self.me_status.setObjectName("meStatus")
        col.addWidget(name)
        col.addWidget(self.me_status)
        mb.addLayout(col, 1)
        out = round_button(icons.logout(), "Log out", 34)
        out.clicked.connect(self.logout)
        mb.addWidget(out)
        v.addWidget(me_bar)
        return side

    def _build_chat_area(self) -> QWidget:
        self.stack = QStackedWidget()

        empty = QLabel("Select a chat or press ✎ to start a new one")
        empty.setObjectName("emptyState")
        empty.setAlignment(Qt.AlignCenter)
        empty.setStyleSheet("background: #F4F5F8;")
        self.stack.addWidget(empty)

        page = QWidget()
        pv = QVBoxLayout(page)
        pv.setContentsMargins(0, 0, 0, 0)
        pv.setSpacing(0)

        # header -------------------------------------------------------------
        header = QWidget()
        header.setObjectName("chatHeader")
        header.setAttribute(Qt.WA_StyledBackground)
        header.setFixedHeight(76)
        hh = QHBoxLayout(header)
        hh.setContentsMargins(24, 0, 20, 0)
        hh.setSpacing(12)
        self.h_avatar = Avatar("", "", 46)
        hh.addWidget(self.h_avatar)
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addStretch()
        self.h_name = ElidedLabel("")
        self.h_name.setObjectName("chatName")
        self.h_status = QLabel("")
        self.h_status.setObjectName("chatStatus")
        col.addWidget(self.h_name)
        col.addWidget(self.h_status)
        col.addStretch()
        hh.addLayout(col, 1)
        self.algo_chip = QPushButton()
        self.algo_chip.setObjectName("algoChip")
        self.algo_chip.setIcon(icons.lock())
        self.algo_chip.setCursor(Qt.PointingHandCursor)
        self.algo_chip.setToolTip("Encryption is turned on or off for everyone by the admin")
        self.algo_chip.clicked.connect(lambda: self._chat_menu(self.algo_chip))
        hh.addWidget(self.algo_chip)
        self.more_btn = round_button(icons.more(), "More")
        self.more_btn.clicked.connect(lambda: self._chat_menu(self.more_btn))
        hh.addWidget(self.more_btn)
        pv.addWidget(header)

        # messages -----------------------------------------------------------
        self.scroll = QScrollArea()
        self.scroll.setObjectName("messagesArea")
        self.scroll.setWidgetResizable(True)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        container = QWidget()
        container.setObjectName("messagesContainer")
        self.msg_layout = QVBoxLayout(container)
        self.msg_layout.setContentsMargins(28, 12, 28, 12)
        self.msg_layout.setSpacing(2)
        self.msg_layout.addStretch()
        self.scroll.setWidget(container)
        sb = self.scroll.verticalScrollBar()
        sb.rangeChanged.connect(lambda _mn, mx: self._at_bottom and sb.setValue(mx))
        sb.valueChanged.connect(lambda val: setattr(self, "_at_bottom", val >= sb.maximum() - 40))
        pv.addWidget(self.scroll, 1)

        # composer -----------------------------------------------------------
        composer = QWidget()
        composer.setObjectName("composer")
        composer.setAttribute(Qt.WA_StyledBackground)
        cv = QVBoxLayout(composer)
        cv.setContentsMargins(28, 6, 28, 18)
        cv.setSpacing(8)
        self.notice = QLabel("")
        self.notice.setObjectName("notice")
        self.notice.setWordWrap(True)
        self.notice.hide()
        cv.addWidget(self.notice)
        row = QHBoxLayout()
        row.setSpacing(10)
        self.input = QLineEdit()
        self.input.setObjectName("messageInput")
        self.input.setPlaceholderText("Type a message")
        self.input.returnPressed.connect(self.send_message)
        self.input.textEdited.connect(self._on_typing)
        row.addWidget(self.input, 1)
        send = QToolButton()
        send.setObjectName("sendButton")
        send.setIcon(icons.send())
        send.setIconSize(QSize(24, 24))
        send.setFixedSize(44, 44)
        send.setCursor(Qt.PointingHandCursor)
        send.setToolTip("Send")
        send.clicked.connect(self.send_message)
        row.addWidget(send)
        cv.addLayout(row)
        pv.addWidget(composer)

        self.stack.addWidget(page)
        return self.stack

    # ================================================================ data loading
    def display_name(self, username: str) -> str:
        if username == self.me:
            return self.my_name
        return self.users.get(username, {}).get("display_name", username)

    def refresh_users(self) -> None:
        try:
            self.users = {u["username"]: u for u in self.api.users()}
            self.engine.check_accounts(list(self.users.values()))
        except ApiError as e:
            self.me_status.setText(str(e))

    def refresh_all(self) -> None:
        self.refresh_users()
        try:
            self.convs = {c["peer"]: {"last": c["last_message"], "unread": c["unread"]}
                          for c in self.api.conversations()}
        except ApiError as e:
            self.me_status.setText(str(e))
        self.rebuild_list()
        self.update_header()

    # ================================================================ conversation list
    def rebuild_list(self) -> None:
        q = self.search.text().strip().lower()
        peers = set(self.convs) | {p for p in self.store.data["pinned"] if p in self.users}
        if self.current:
            peers.add(self.current)
        if q:
            peers = {p for p in peers if q in p or q in self.display_name(p).lower()}

        def last_id(p):
            last = self.convs.get(p, {}).get("last")
            return last["id"] if last else -1

        ordered = sorted(peers, key=last_id, reverse=True)
        pinned = [p for p in ordered if self.store.is_pinned(p)]
        others = [p for p in ordered if not self.store.is_pinned(p)]

        self.list.clear()
        if pinned:
            self._section("📌  Pinned")
            for p in pinned:
                self._list_entry(p)
        if others:
            if pinned:
                self._section("💬  All Messages")
            for p in others:
                self._list_entry(p)
        if not ordered:
            item = QListWidgetItem("No chats found" if q else "No chats yet. Press ✎ to start one.")
            item.setFlags(Qt.NoItemFlags)
            self.list.addItem(item)

    def _section(self, text: str) -> None:
        item = QListWidgetItem()
        item.setFlags(Qt.NoItemFlags)
        item.setSizeHint(QSize(0, 34))
        label = QLabel(text)
        label.setObjectName("sectionLabel")
        self.list.addItem(item)
        self.list.setItemWidget(item, label)

    def _list_entry(self, peer: str) -> None:
        conv = self.convs.get(peer, {"last": None, "unread": 0})
        last = conv["last"]
        preview, time_text, mine, read = "", "", False, False
        if last:
            text, ok = self.engine.decrypt(last)
            mine = last["sender"] == self.me
            preview = (("You: " if mine else "") + text) if ok else "🔒 Encrypted message"
            time_text = list_time(parse_time(last["created_at"]))
            read = bool(last.get("read_at"))
        item = QListWidgetItem()
        item.setData(Qt.UserRole, peer)
        item.setSizeHint(QSize(0, ConversationItem.HEIGHT))
        w = ConversationItem(peer, self.display_name(peer))
        w.set_state(online=self.users.get(peer, {}).get("online", False), preview=preview,
                    time_text=time_text, unread=conv["unread"], typing=peer in self.typing,
                    last_mine=mine, last_read=read)
        self.list.addItem(item)
        self.list.setItemWidget(item, w)
        if peer == self.current:
            item.setSelected(True)

    def _toggle_search(self, on: bool) -> None:
        self.search.setVisible(on)
        if on:
            self.search.setFocus()
        else:
            self.search.clear()

    def _list_menu(self, pos: QPoint) -> None:
        item = self.list.itemAt(pos)
        peer = item.data(Qt.UserRole) if item else None
        if not peer:
            return
        menu = QMenu(self)
        menu.addAction("Unpin chat" if self.store.is_pinned(peer) else "Pin chat",
                       lambda: (self.store.toggle_pin(peer), self.rebuild_list()))
        menu.exec(self.list.mapToGlobal(pos))

    def new_chat(self) -> None:
        self.refresh_users()
        dlg = NewChatDialog(self.users, self)
        if dlg.exec() and dlg.selected:
            self.open_chat(dlg.selected)

    # ================================================================ chat view
    def open_chat(self, peer: str) -> None:
        self.current = peer
        self.stack.setCurrentIndex(1)
        self.update_header()
        self._clear_messages()
        try:
            history = self.api.messages(peer)
        except ApiError as e:
            history = []
            self.show_notice(str(e))
        self._at_bottom = True
        for m in history:
            self.add_message_row(m, save=False)
        self.store.save()

        conv = self.convs.setdefault(peer, {"last": history[-1] if history else None, "unread": 0})
        if conv["unread"]:
            self.conn.send({"type": "read", "peer": peer})
            conv["unread"] = 0
        self.rebuild_list()
        self.update_notice(start=False)
        self.input.setFocus()

    def _clear_messages(self) -> None:
        while self.msg_layout.count() > 1:
            w = self.msg_layout.takeAt(0).widget()
            if w:
                w.deleteLater()
        self.rows.clear()
        self.pending.clear()
        self._has_failed_rows = False
        self._last_date = None
        self._last_group = None

    def add_message_row(self, msg: dict, save: bool = True, pending_text: str | None = None) -> MessageRow:
        mine = msg["sender"] == self.me
        when = parse_time(msg["created_at"])
        if pending_text is not None:
            text, ok = pending_text, True
        else:
            text, ok = self.engine.decrypt(msg, save=save)
            self._has_failed_rows |= not ok

        if when.date() != self._last_date:
            self.msg_layout.insertWidget(self.msg_layout.count() - 1, DateSeparator(date_label(when.date())))
            self._last_date = when.date()
            self._last_group = None
        show_header = not (self._last_group and self._last_group[0] == msg["sender"]
                           and when - self._last_group[1] < GROUP_GAP)
        self._last_group = (msg["sender"], when)

        row = MessageRow(mine=mine, sender_name=self.display_name(msg["sender"]),
                         sender_key=msg["sender"], text=text, when=when, show_header=show_header,
                         ok=ok, tooltip=wire_tooltip(msg) if msg.get("payload") is not None else "",
                         status="read" if msg.get("read_at") else "sent")
        self.msg_layout.insertWidget(self.msg_layout.count() - 1, row)
        if msg.get("id") is not None:
            row.msg_id = msg["id"]
            self.rows[msg["id"]] = row
        return row

    def update_header(self) -> None:
        peer = self.current
        if not peer:
            return
        u = self.users.get(peer, {})
        self.h_avatar.set_person(self.display_name(peer), peer)
        self.h_avatar.set_online(u.get("online", False))
        self.h_name.setText(self.display_name(peer))
        if peer in self.typing:
            text, state = "Typing…", "typing"
        elif u.get("online"):
            text, state = "Online", "online"
        else:
            text, state = f"@{peer} · Offline", "offline"
        self.h_status.setText(text)
        self.h_status.setProperty("state", state)
        restyle(self.h_status)
        self.algo_chip.setText(" Encrypted" if self.encryption else " Not encrypted")
        self.algo_chip.setProperty("state", "on" if self.encryption else "off")
        restyle(self.algo_chip)

    @property
    def scheme(self) -> str:
        """The scheme for every chat: decided by the admin's encryption switch."""
        return "SealedPost" if self.encryption else "Plaintext"

    # ---------------------------------------------------------------- chat menu
    def _chat_menu(self, anchor: QWidget) -> None:
        peer = self.current
        if not peer:
            return
        menu = QMenu(self)
        head = menu.addAction("Encryption: ON (AES + DH + RSA)" if self.encryption
                              else "Encryption: OFF (plaintext)")
        head.setEnabled(False)
        note = menu.addAction("Set by the admin for everyone")
        note.setEnabled(False)
        alg = algorithms.get(self.scheme)
        if alg and (alg.uses_handshake or alg.uses_certificate):
            menu.addSeparator()
        if alg and alg.uses_certificate:
            menu.addAction(f"View {self.display_name(peer)}'s certificate…", self.show_certificate)
        if alg and alg.uses_handshake:
            menu.addAction("Restart key exchange", self.restart_key_exchange)
        menu.addSeparator()
        menu.addAction("Unpin chat" if self.store.is_pinned(peer) else "Pin chat",
                       lambda: (self.store.toggle_pin(peer), self.rebuild_list()))
        menu.exec(anchor.mapToGlobal(QPoint(0, anchor.height() + 4)))

    def restart_key_exchange(self) -> None:
        if not self.current:
            return
        self.engine.restart_key_exchange(self.current, self.scheme)
        self.update_notice(start=True)

    def show_certificate(self) -> None:
        peer = self.current
        if not peer:
            return
        try:
            cert = self.engine.peer_certificate(peer)
        except CertificateError as e:
            QMessageBox.warning(self, "Certificate", f"{peer}'s certificate could not be trusted:\n\n{e}")
            return
        fingerprint = x509.fingerprint(cert["pem"])
        fingerprint = " ".join(fingerprint[i:i + 4] for i in range(0, 64, 4)).upper()
        QMessageBox.information(
            self, "Certificate",
            f"<b>{peer}</b>'s certificate was checked and is signed by <b>{cert.get('issuer')}</b>.<br><br>"
            f"Serial number: {cert.get('serial')}<br>"
            f"Valid from: {str(cert.get('not_before', ''))[:16].replace('T', ' ')}<br>"
            f"Valid until: {str(cert.get('not_after', ''))[:16].replace('T', ' ')}<br>"
            f"SHA-256 fingerprint: <tt>{fingerprint}</tt>")

    def update_notice(self, start: bool) -> None:
        if not self.current:
            return
        reason = self.engine.readiness(self.current, self.scheme, start=start)
        self.show_notice(reason)

    def show_notice(self, text: str | None) -> None:
        self.notice.setText(text or "")
        self.notice.setVisible(bool(text))

    # ---------------------------------------------------------------- sending
    def send_message(self) -> None:
        text = self.input.text().strip()
        peer = self.current
        if not text or not peer:
            return
        name = self.scheme
        reason = self.engine.readiness(peer, name, start=True)
        if reason:
            self.show_notice(reason)
            return
        if not self.conn.connected:
            self.show_notice("Not connected to the server. Reconnecting…")
            return
        try:
            payload = self.engine.encrypt(peer, name, text)
        except Exception as e:
            self.show_notice(f"Encryption failed ({name}): {_err(e)}")
            return

        client_id = uuid.uuid4().hex
        msg = {"sender": self.me, "recipient": peer, "algorithm": name, "payload": payload,
               "created_at": datetime.now(timezone.utc).isoformat(), "read_at": None}
        self._at_bottom = True
        row = self.add_message_row(msg, pending_text=text)
        row.set_status("pending")
        self.pending[client_id] = row
        self._my_posts.add(client_id)
        self.input.clear()
        self.show_notice(None)
        self._sender.submit(self._post, client_id, peer, name, payload, text)

    def _post(self, client_id: str, peer: str, name: str, payload: str, text: str) -> None:
        """Runs in the background: HTTP POST the message, then report to the window."""
        try:
            result = self.api.send_message(peer, name, payload, client_id, session=self._sender_http)
        except Exception as e:
            result = e
        try:
            self._posted.emit(client_id, peer, text, result)
        except RuntimeError:
            pass  # the window was closed meanwhile

    def _on_posted(self, client_id: str, peer: str, text: str, result) -> None:
        row = self.pending.pop(client_id, None)
        if isinstance(result, Exception):
            if row:
                row.set_status("failed")
                if not self.input.text():
                    self.input.setText(text)  # so it can be sent again
            self.show_notice(f"Message to {self.display_name(peer)} not sent: {_err(result)}")
            return
        self.engine.remember_sent(result["id"], text)
        if row:
            row.msg_id = result["id"]
            self.rows[result["id"]] = row
            row.set_status("read" if result.get("read_at") else "sent")
            row.set_tooltip(wire_tooltip(result))
        elif peer == self.current and result["id"] not in self.rows:
            self.add_message_row(result)
        self.convs.setdefault(peer, {"last": None, "unread": 0})["last"] = result
        self.rebuild_list()

    def _on_typing(self, _text: str) -> None:
        if self.current and time.monotonic() - self._last_typing_sent > 2.5:
            self._last_typing_sent = time.monotonic()
            self.conn.send({"type": "typing", "to": self.current})

    # ================================================================ server events
    def on_event(self, ev: dict) -> None:
        """A signal from the server. Messages and handshakes are then fetched by HTTP."""
        try:
            self._handle_event(ev)
        except ApiError as e:
            self.show_notice(f"Could not fetch new data: {_err(e)}")

    def _handle_event(self, ev: dict) -> None:
        kind = ev.get("type")
        if kind == "message":
            self._on_incoming(self.api.receive_message(ev["id"]))
        elif kind == "sent":
            self._on_sent(ev)
        elif kind == "typing":
            self._set_typing(ev["from"])
        elif kind == "read":
            self._on_read(ev["by"], set(ev["ids"]))
        elif kind == "presence":
            if ev["username"] in self.users:
                self.users[ev["username"]]["online"] = ev["online"]
            else:
                self.refresh_users()
            self.rebuild_list()
            self.update_header()
        elif kind == "handshake":
            if ev["id"] in self._handled_handshakes:
                return  # signalled twice, for example around a reconnect
            hs = self.api.receive_handshake(ev["id"])
            self._handled_handshakes.add(ev["id"])
            error = self.engine.on_handshake(hs)
            if hs["sender"] == self.current:
                if error:
                    self.show_notice(error)
                elif self._has_failed_rows:
                    self.open_chat(self.current)  # the new key may open messages that failed before
                else:
                    self.update_notice(start=False)
            if not error:
                self.rebuild_list()
        elif kind == "certificate_revoked":
            peer = ev["username"]
            self.engine.forget_peer(peer)
            if peer == self.current:
                self.show_notice(f"An admin revoked {peer}'s certificate. "
                                 "A new secure session will be set up with their new key.")
        elif kind == "user_deleted":
            self._on_user_deleted(ev["username"])
        elif kind == "encryption":
            self._on_encryption(bool(ev.get("enabled")))
        elif kind == "error":
            self.show_notice(ev.get("detail", "Server error"))

    def _on_encryption(self, enabled: bool) -> None:
        """The admin turned encryption on or off for everyone."""
        changed = enabled != self.encryption
        self.encryption = enabled
        if enabled and changed and self.engine.identity_problem:
            self.engine.setup_identity()  # get a certificate now if log-in couldn't
        self.update_header()
        if not self.current:
            return
        reason = self.engine.readiness(self.current, self.scheme, start=False)
        if reason:
            self.show_notice(reason)
        elif changed:
            self.show_notice("The admin turned encryption " + ("ON: new messages are end-to-end encrypted."
                                                               if enabled else "OFF: new messages are sent as plaintext."))

    def _on_user_deleted(self, username: str) -> None:
        self.engine.forget_peer(username)
        self.users.pop(username, None)
        self.convs.pop(username, None)
        if self.store.is_pinned(username):
            self.store.toggle_pin(username)
        if self.current == username:
            self.current = None
            self._clear_messages()
            self.show_notice(None)
            self.stack.setCurrentIndex(0)
        self.rebuild_list()

    def _on_incoming(self, m: dict) -> None:
        peer = m["sender"]
        if peer not in self.users:
            self.refresh_users()
        conv = self.convs.setdefault(peer, {"last": None, "unread": 0})
        conv["last"] = m
        self._clear_typing(peer, refresh=False)
        if peer == self.current:
            if m["id"] not in self.rows:  # not already loaded with the history
                self.add_message_row(m)
            self.conn.send({"type": "read", "peer": peer})
        else:
            conv["unread"] += 1
            QApplication.alert(self)
        self.rebuild_list()
        self.update_header()

    def _on_sent(self, ev: dict) -> None:
        """One of my devices sent a message."""
        if ev.get("client_id") in self._my_posts:
            return  # sent from this window: the POST's answer handles it
        m = self.api.receive_message(ev["id"])
        if m["recipient"] == self.current and m["id"] not in self.rows:
            self.add_message_row(m)  # sent from another device of mine
        self.convs.setdefault(m["recipient"], {"last": None, "unread": 0})["last"] = m
        self.rebuild_list()

    def _on_read(self, by: str, ids: set[int]) -> None:
        conv = self.convs.get(by)
        if conv and conv["last"] and conv["last"].get("id") in ids:
            conv["last"]["read_at"] = "read"
        if by == self.current:
            for msg_id in ids:
                if msg_id in self.rows:
                    self.rows[msg_id].set_status("read")
        self.rebuild_list()

    def _set_typing(self, peer: str) -> None:
        timer = self.typing.get(peer)
        if timer is None:
            timer = QTimer(self, singleShot=True, interval=3500)
            timer.timeout.connect(lambda p=peer: self._clear_typing(p))
            self.typing[peer] = timer
        timer.start()
        self.rebuild_list()
        self.update_header()

    def _clear_typing(self, peer: str, refresh: bool = True) -> None:
        timer = self.typing.pop(peer, None)
        if timer:
            timer.stop()
            timer.deleteLater()
        if refresh:
            self.rebuild_list()
            self.update_header()

    def look_for_server(self) -> None:
        """The server stopped answering: it may have a new IP address. Search the network."""
        if self._searching or not self.api.server_id or time.time() - self._last_search < 8:
            return
        self._searching = True
        self._last_search = time.time()
        threading.Thread(target=lambda: self._server_found.emit(find_servers()), daemon=True).start()

    def _on_server_found(self, servers: list) -> None:
        self._searching = False
        for s in servers:
            if s.get("server_id") == self.api.server_id and normalize_url(s["url"]) != self.api.base_url:
                self.api.move_to(s["url"])
                self.conn.url = self.api.ws_url
                save_settings(server=self.api.base_url)
                self.me_status.setText(f"Server moved to {self.api.base_url}, reconnecting…")
                self.conn.retry_now()
                return

    def on_connection(self, connected: bool) -> None:
        self.me_status.setText("Online" if connected else "Reconnecting…")
        if connected:
            # Re-fetch now that live presence updates reach us, so nothing is missed in between.
            self.refresh_all()
            if self._was_connected and self.current:  # came back after a drop
                self.open_chat(self.current)
            self._was_connected = True

    # ================================================================ logout / close
    def on_session_ended(self) -> None:
        """An admin logged us out, or disabled/deleted the account."""
        self.me_status.setText("Logged out")
        QMessageBox.information(
            self, "Logged out",
            "You have been logged out by an administrator.\n\n"
            "If your account was disabled you won't be able to log in again until it is re-enabled.")
        self.logout()

    def logout(self) -> None:
        self.close()  # first, so messages still being sent keep their log-in
        self.api.logout()
        self.logged_out.emit()

    def closeEvent(self, event) -> None:
        self._renewal.stop()
        self.conn.close()
        self._sender.shutdown(wait=True)       # finish messages that are still being sent
        QApplication.sendPostedEvents(self)    # and save their text on this device
        super().closeEvent(event)
