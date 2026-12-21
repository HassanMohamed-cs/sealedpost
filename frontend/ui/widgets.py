"""Reusable pieces of the chat UI."""

import hashlib
from datetime import date, datetime, timedelta

from PySide6.QtCore import QRectF, QSize, Qt
from PySide6.QtGui import QColor, QFont, QFontMetrics, QPainter, QPen
from PySide6.QtWidgets import (QHBoxLayout, QLabel, QSizePolicy, QToolButton, QVBoxLayout,
                               QWidget)

from . import theme

# ---------------------------------------------------------------- time helpers

def parse_time(iso: str) -> datetime:
    return datetime.fromisoformat(iso).astimezone()  # server time is UTC -> local time


def clock(dt: datetime) -> str:
    return dt.strftime("%I:%M %p").lstrip("0")


def list_time(dt: datetime) -> str:
    today = date.today()
    if dt.date() == today:
        return clock(dt)
    if dt.date() == today - timedelta(days=1):
        return "Yesterday"
    return dt.strftime("%b %d").replace(" 0", " ")


def date_label(d: date) -> str:
    today = date.today()
    pretty = d.strftime("%b %d").replace(" 0", " ")
    if d == today:
        return f"Today, {pretty}"
    if d == today - timedelta(days=1):
        return f"Yesterday, {pretty}"
    return d.strftime("%A, ") + pretty + (f", {d.year}" if d.year != today.year else "")


# ---------------------------------------------------------------- basic widgets

def initials(name: str) -> str:
    parts = [p for p in name.replace("_", " ").replace(".", " ").split() if p]
    if not parts:
        return "?"
    if len(parts) == 1:
        return parts[0][:2].upper()
    return (parts[0][0] + parts[1][0]).upper()


def avatar_color(key: str) -> str:
    digest = int(hashlib.md5(key.encode()).hexdigest(), 16)
    return theme.AVATAR_COLORS[digest % len(theme.AVATAR_COLORS)]


class Avatar(QWidget):
    """Colored circle with initials and an optional green 'online' dot."""

    def __init__(self, name: str, key: str, size: int = 44, parent=None) -> None:
        super().__init__(parent)
        self.name, self.key, self.online = name, key, None
        self.setFixedSize(size, size)

    def set_person(self, name: str, key: str) -> None:
        self.name, self.key = name, key
        self.update()

    def set_online(self, online: bool | None) -> None:
        self.online = online
        self.update()

    def paintEvent(self, event) -> None:
        s = self.width()
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setPen(Qt.NoPen)
        p.setBrush(QColor(avatar_color(self.key)))
        p.drawEllipse(QRectF(0, 0, s, s))
        font = QFont(self.font())
        font.setPixelSize(max(9, int(s * 0.36)))
        font.setBold(True)
        p.setFont(font)
        p.setPen(QColor("white"))
        p.drawText(QRectF(0, 0, s, s), Qt.AlignCenter, initials(self.name))
        if self.online:
            r = s * 0.15
            p.setPen(QPen(QColor("white"), 2))
            p.setBrush(QColor(theme.GREEN))
            p.drawEllipse(QRectF(s - 2 * r - 1, s - 2 * r - 1, 2 * r, 2 * r))
        p.end()


class ElidedLabel(QLabel):
    """Single-line label that ends with … when it doesn't fit."""

    def __init__(self, text: str = "", parent=None) -> None:
        super().__init__(parent)
        self._full = text
        self.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.setText(text)

    def setText(self, text: str) -> None:
        self._full = text
        super().setText(text)

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        p.setPen(self.palette().color(self.foregroundRole()))
        p.setFont(self.font())
        elided = QFontMetrics(self.font()).elidedText(self._full, Qt.ElideRight, self.width())
        p.drawText(self.rect(), int(Qt.AlignVCenter | Qt.AlignLeft), elided)
        p.end()


def round_button(icon, tooltip: str, size: int = 38) -> QToolButton:
    b = QToolButton()
    b.setObjectName("roundButton")
    b.setIcon(icon)
    b.setIconSize(QSize(22, 22))
    b.setFixedSize(size, size)
    b.setStyleSheet(f"border-radius: {size // 2}px;")
    b.setToolTip(tooltip)
    b.setCursor(Qt.PointingHandCursor)
    return b


def restyle(w: QWidget) -> None:
    """Re-apply the stylesheet after changing a dynamic property."""
    w.style().unpolish(w)
    w.style().polish(w)


# ---------------------------------------------------------------- conversation list

class ConversationItem(QWidget):
    HEIGHT = 70

    def __init__(self, username: str, display_name: str, parent=None) -> None:
        super().__init__(parent)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.setFixedHeight(self.HEIGHT)
        row = QHBoxLayout(self)
        row.setContentsMargins(10, 8, 12, 8)
        row.setSpacing(12)

        self.avatar = Avatar(display_name, username, 46)
        row.addWidget(self.avatar)

        mid = QVBoxLayout()
        mid.setSpacing(3)
        self.name = ElidedLabel(display_name)
        self.name.setObjectName("convName")
        self.preview = ElidedLabel("")
        self.preview.setObjectName("convPreview")
        mid.addStretch()
        mid.addWidget(self.name)
        mid.addWidget(self.preview)
        mid.addStretch()
        row.addLayout(mid, 1)

        right = QVBoxLayout()
        right.setSpacing(5)
        self.time = QLabel("")
        self.time.setObjectName("convTime")
        self.time.setAlignment(Qt.AlignRight)
        self.badge = QLabel("")
        self.badge.setObjectName("badge")
        self.badge.setFixedHeight(18)
        self.badge.setAlignment(Qt.AlignCenter)
        self.ticks = QLabel("")
        self.ticks.setObjectName("ticks")
        right.addStretch()
        right.addWidget(self.time, 0, Qt.AlignRight)
        right.addWidget(self.badge, 0, Qt.AlignRight)
        right.addWidget(self.ticks, 0, Qt.AlignRight)
        right.addStretch()
        row.addLayout(right)

    def set_state(self, *, online: bool, preview: str, time_text: str, unread: int,
                  typing: bool, last_mine: bool, last_read: bool) -> None:
        self.avatar.set_online(online)
        self.preview.setText("Typing…" if typing else preview)
        self.preview.setProperty("typing", typing)
        restyle(self.preview)
        self.time.setText(time_text)
        self.badge.setVisible(unread > 0)
        self.badge.setText(str(unread) if unread < 100 else "99+")
        show_ticks = last_mine and unread == 0
        self.ticks.setVisible(show_ticks)
        self.ticks.setText("✓✓" if last_read else "✓")
        self.ticks.setProperty("read", last_read)
        restyle(self.ticks)


# ---------------------------------------------------------------- messages

class DateSeparator(QWidget):
    def __init__(self, text: str, parent=None) -> None:
        super().__init__(parent)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 10, 0, 6)
        chip = QLabel(text)
        chip.setObjectName("dateChip")
        lay.addStretch()
        lay.addWidget(chip)
        lay.addStretch()


class MessageRow(QWidget):
    """One message. `show_header` = first message of a group (shows avatar, name and time)."""

    MAX_BUBBLE_WIDTH = 440

    def __init__(self, *, mine: bool, sender_name: str, sender_key: str, text: str,
                 when: datetime, show_header: bool, ok: bool = True,
                 tooltip: str = "", status: str = "sent", parent=None) -> None:
        super().__init__(parent)
        self.mine = mine
        self.msg_id: int | None = None
        # Never take extra height: in a short chat the empty space must stay below
        # the messages, not be shared out between the rows (which made bubbles tall).
        self.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
        outer = QHBoxLayout(self)
        outer.setContentsMargins(0, 8 if show_header else 1, 0, 1)
        outer.setSpacing(10)

        avatar_slot = QWidget()
        avatar_slot.setFixedWidth(38)
        slot_lay = QVBoxLayout(avatar_slot)
        slot_lay.setContentsMargins(0, 0, 0, 0)
        if show_header:
            slot_lay.addWidget(Avatar(sender_name, sender_key, 38))
        slot_lay.addStretch()

        column = QVBoxLayout()
        column.setSpacing(6)
        if show_header:
            header = QHBoxLayout()
            header.setSpacing(8)
            name = QLabel("You" if mine else sender_name)
            name.setObjectName("senderName")
            t = QLabel(clock(when))
            t.setObjectName("msgTime")
            if mine:
                header.addStretch()
                header.addWidget(t)
                header.addWidget(name)
            else:
                header.addWidget(name)
                header.addWidget(t)
                header.addStretch()
            column.addLayout(header)

        bubble_row = QHBoxLayout()
        bubble_row.setSpacing(6)
        self.bubble = QLabel(text)
        self.bubble.setTextFormat(Qt.PlainText)  # never render incoming text as HTML
        self.bubble.setWordWrap(True)
        self.bubble.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.bubble.setMaximumWidth(self.MAX_BUBBLE_WIDTH)
        self.bubble.setSizePolicy(QSizePolicy.Maximum, QSizePolicy.Preferred)
        self.bubble.setObjectName("bubbleError" if not ok else ("bubbleOut" if mine else "bubbleIn"))
        # Word-wrapped QLabels size badly; wrap only text that doesn't fit on one line.
        self.bubble.ensurePolished()
        fm = QFontMetrics(self.bubble.font())
        natural = max(fm.horizontalAdvance(line) for line in (text.splitlines() or [""])) + 40
        if natural <= self.MAX_BUBBLE_WIDTH:
            self.bubble.setWordWrap(False)
        else:
            self.bubble.setFixedWidth(self.MAX_BUBBLE_WIDTH)
        if tooltip:
            self.bubble.setToolTip(tooltip)
        self.ticks = QLabel("")
        self.ticks.setObjectName("ticks")
        if mine:
            bubble_row.addStretch()
            bubble_row.addWidget(self.ticks, 0, Qt.AlignBottom)
            bubble_row.addWidget(self.bubble)
        else:
            bubble_row.addWidget(self.bubble)
            bubble_row.addStretch()
        column.addLayout(bubble_row)
        self.set_status(status)

        if mine:
            outer.addLayout(column, 1)
            outer.addWidget(avatar_slot)
        else:
            outer.addWidget(avatar_slot)
            outer.addLayout(column, 1)

    def set_status(self, status: str) -> None:
        """status: 'pending' | 'sent' | 'read' | 'failed' (only shown on my own messages)."""
        if not self.mine:
            self.ticks.hide()
            return
        self.ticks.setText({"pending": "🕓", "sent": "✓", "read": "✓✓", "failed": "⚠"}.get(status, ""))
        self.ticks.setToolTip({"pending": "Sending…", "sent": "Sent", "read": "Read",
                               "failed": "Not sent"}.get(status, ""))
        self.ticks.setProperty("read", status == "read")
        restyle(self.ticks)

    def set_tooltip(self, tooltip: str) -> None:
        self.bubble.setToolTip(tooltip)
