"""Colors and the Qt stylesheet (QSS) - the look of the whole app lives here."""

ACCENT = "#1E5EFF"          # blue: title, outgoing bubbles, buttons
ACCENT_SOFT = "#EEF3FF"     # selected conversation
TEXT = "#1B1D22"
TEXT_MUTED = "#8B9099"
GREEN = "#1FA971"           # typing / online
RED = "#E5484D"             # unread badge
BORDER = "#ECEEF2"
CHAT_BG = "#F4F5F8"
WHITE = "#FFFFFF"

AVATAR_COLORS = ["#F26B1D", "#1E5EFF", "#14A38B", "#9B5DE5", "#E5484D",
                 "#F2A516", "#2D9CDB", "#D6457A", "#3FA34D", "#5B6CFF"]

FONT_FAMILIES = ["Segoe UI", "SF Pro Text", ".AppleSystemUIFont", "Helvetica Neue", "Arial"]

STYLESHEET = f"""
* {{ color: {TEXT}; font-size: 13px; }}
QMainWindow, QDialog, #loginRoot {{ background: {CHAT_BG}; }}

/* ---------- left panel ---------- */
#sidebar {{ background: {WHITE}; border-right: 1px solid {BORDER}; }}
#sidebarTitle {{ color: {ACCENT}; font-size: 24px; font-weight: 700; }}
#sectionLabel {{ color: {TEXT_MUTED}; font-size: 12px; padding: 10px 4px 4px 4px; }}
#meBar {{ border-top: 1px solid {BORDER}; background: {WHITE}; }}
#meName {{ font-weight: 600; }}
#meStatus {{ color: {TEXT_MUTED}; font-size: 11px; }}

QListWidget#convList {{ background: transparent; border: none; outline: none; }}
QListWidget#convList::item {{ border-radius: 12px; margin: 1px 0; }}
QListWidget#convList::item:selected {{ background: {ACCENT_SOFT}; }}
QListWidget#convList::item:hover:!selected {{ background: #F7F8FA; }}

#convName {{ font-size: 14px; font-weight: 600; }}
#convPreview {{ color: {TEXT_MUTED}; font-size: 12px; }}
#convPreview[typing="true"] {{ color: {GREEN}; }}
#convTime {{ color: {TEXT_MUTED}; font-size: 11px; }}
#badge {{ background: {RED}; color: white; border-radius: 9px; font-size: 10px;
          font-weight: 700; padding: 0 5px; min-width: 8px; }}

QToolButton#roundButton {{ background: #F3F4F7; border: none; border-radius: 19px; }}
QToolButton#roundButton:hover {{ background: #E7E9EE; }}
QToolButton#roundButton:checked {{ background: {ACCENT_SOFT}; }}

QLineEdit#search {{ background: #F3F4F7; border: none; border-radius: 12px; padding: 9px 12px; }}

/* ---------- chat header ---------- */
#chatHeader {{ background: {WHITE}; border-bottom: 1px solid {BORDER}; }}
#chatName {{ font-size: 17px; font-weight: 700; }}
#chatStatus {{ color: {TEXT_MUTED}; font-size: 12px; }}
#chatStatus[state="typing"] {{ color: {GREEN}; }}
#chatStatus[state="online"] {{ color: {GREEN}; }}
QPushButton#algoChip {{ background: {ACCENT_SOFT}; color: {ACCENT}; border: none; border-radius: 14px;
                        padding: 6px 12px; font-size: 12px; font-weight: 600; }}
QPushButton#algoChip:hover {{ background: #E1E9FF; }}
QPushButton#algoChip[state="off"] {{ background: #F1F2F5; color: {TEXT_MUTED}; }}
QPushButton#algoChip[state="off"]:hover {{ background: #E8EAEE; }}

/* ---------- messages ---------- */
QScrollArea#messagesArea, #messagesContainer {{ background: {CHAT_BG}; border: none; }}
#dateChip {{ background: {WHITE}; border-radius: 12px; padding: 5px 12px; font-size: 11px;
             color: {TEXT}; border: 1px solid {BORDER}; }}
#senderName {{ font-weight: 600; font-size: 13px; }}
#msgTime {{ color: {TEXT_MUTED}; font-size: 11px; }}
#bubbleIn {{ background: {WHITE}; border-radius: 14px; padding: 10px 14px;
             border: 1px solid {BORDER}; font-size: 13px; }}
#bubbleOut {{ background: {ACCENT}; color: white; border-radius: 14px; padding: 10px 14px; font-size: 13px; }}
#bubbleError {{ background: #FFF4F4; color: #B3261E; border-radius: 14px; padding: 10px 14px;
                border: 1px solid #F6D4D4; font-size: 12px; font-style: italic; }}
#ticks {{ color: {TEXT_MUTED}; font-size: 11px; }}
#ticks[read="true"] {{ color: {ACCENT}; }}
#emptyState {{ color: {TEXT_MUTED}; font-size: 15px; }}

/* ---------- composer ---------- */
#composer {{ background: {CHAT_BG}; }}
QLineEdit#messageInput {{ background: {WHITE}; border: 1px solid {BORDER}; border-radius: 22px;
                          padding: 11px 18px; font-size: 13px; }}
QLineEdit#messageInput:focus {{ border: 1px solid #C9D6FF; }}
QToolButton#sendButton {{ background: {ACCENT}; border: none; border-radius: 22px; }}
QToolButton#sendButton:hover {{ background: #1A51DB; }}
QToolButton#sendButton:disabled {{ background: #AFC3FF; }}
#notice {{ background: #FFF8E6; color: #8A5A00; border: 1px solid #F5DFA6; border-radius: 10px;
           padding: 8px 12px; font-size: 12px; }}

/* ---------- login ---------- */
#loginCard {{ background: {WHITE}; border-radius: 20px; border: 1px solid {BORDER}; }}
#brand {{ color: {ACCENT}; font-size: 15px; font-weight: 700; letter-spacing: 0.5px; }}
#loginTitle {{ font-size: 24px; font-weight: 700; }}
#loginSubtitle {{ color: {TEXT_MUTED}; font-size: 13px; }}
#fieldLabel {{ color: {TEXT_MUTED}; font-size: 12px; font-weight: 600; }}
QLineEdit#field {{ background: #F6F7F9; border: 1px solid {BORDER}; border-radius: 10px; padding: 10px 12px; }}
QLineEdit#field:focus {{ border: 1px solid {ACCENT}; background: {WHITE}; }}
QPushButton#primary {{ background: {ACCENT}; color: white; border: none; border-radius: 10px;
                       padding: 11px; font-size: 14px; font-weight: 600; }}
QPushButton#primary:hover {{ background: #1A51DB; }}
QPushButton#primary:disabled {{ background: #AFC3FF; }}
QPushButton#link {{ background: transparent; border: none; color: {ACCENT}; font-weight: 600; }}
#errorLabel {{ color: {RED}; font-size: 12px; }}

/* ---------- misc ---------- */
QMenu {{ background: {WHITE}; border: 1px solid {BORDER}; border-radius: 10px; padding: 6px; }}
QMenu::item {{ padding: 7px 22px 7px 14px; border-radius: 6px; }}
QMenu::item:selected {{ background: {ACCENT_SOFT}; color: {ACCENT}; }}
QMenu::item:disabled {{ color: #B8BCC4; }}
QMenu::separator {{ height: 1px; background: {BORDER}; margin: 5px 8px; }}
QScrollBar:vertical {{ background: transparent; width: 8px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: #D5D8DE; border-radius: 3px; min-height: 30px; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{ background: none; }}
QToolTip {{ background: {TEXT}; color: white; border: none; padding: 6px 8px; }}
"""
