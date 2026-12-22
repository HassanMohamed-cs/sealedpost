"""Which version of SealedPost this copy of the code is.

The server and every app must run the same version: they share one protocol,
and an old app (for example one that was never pulled) cannot take part in
encrypted chats. The app sends this number when it logs in or signs up, and
the server refuses a different one with a message saying what to update.

Raise it whenever the app and the server must be updated together.
"""

# 3: X.509 certificates, separate CA, messages sent by HTTP POST
# 4: messages and key exchanges are also received by HTTP (GET)
APP_VERSION = 4
