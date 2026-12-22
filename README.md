# Nortix Talk server — Erlang/OTP 27+

* One TLS/TCP port (8443). Every phone keeps ONE persistent connection (`nortix_conn`: one Erlang process per phone).
  Framing is done by the VM itself (`{packet,4}`): 4-byte big-endian length + JSON.
* Storage: **Mnesia** (disc_copies, part of OTP, no external database) for users, sessions, the offline queue (30 days),
  public boards and metadata. Encrypted media (14 days) and password-encrypted account backups are plain files.
* No dependencies: `crypto`, `public_key`, `ssl`, `inets`, `mnesia` and the `json` module (OTP 27+) are all in OTP.
* Login: e-mail + password (PBKDF2) + 6-digit code sent to that e-mail. New phrase-based clients may omit `pwk` in `reg1` and use the recovery protocol below. No phone number, no SMS, no Firebase. Backups live in the user's own Google Drive (the server only sees nothing of them).
  (own STARTTLS SMTP client in `nortix_mail`, e.g. Gmail with an App Password).
* Recovery phrase (stage 1): the phone derives a lookup token from the 12/24-word BIP-39 phrase; the server stores only `sha256("nx-rec-lookup|" + token)` plus the opaque encrypted account export. Ops: `rec_put` (signed, primary session), `rec_begin` (lookup + e-mail code, returns opaque blob + nonce), `rec_finish` (signature over nonce + e-mail code or backup code), `rec_del` (signed + 2FA). `email_key` in `nortix.json` is a 32-byte base64 or 64-hex AES key used to encrypt the 2FA e-mail address at rest; replace the sample value before enabling recovery.
* The server only relays opaque end-to-end encrypted blobs (Double Ratchet stays on the phones).

Modules: `nortix_app/sup` (OTP), `nortix_cfg`, `nortix_db` (Mnesia), `nortix_hub` (ETS: online users, e-mail code flows, rate limits),
`nortix_listener` (TLS accept), `nortix_conn` (protocol), `nortix_mail`, `nortix_sec` (email encryption/backup codes), `nortix_util`.

Protocol (client -> server, JSON with "op" and "rid"): reg1/reg2, log1/log2, rec_begin/rec_finish/rec_del, auth, send, ack, activate, board_put/board_get,
blob_put/blob_get, lookup, card_put, backup_put, rec_put, change_pw, logout, delete_account, ping.
Server -> client: `{"rid","ok",...}` answers, `{"op":"msg","seq":N,"wire":"..."}` (answer with `ack`), `{"op":"kicked"}`.

Manual build: `mkdir ebin; erlc -I include -o ebin src/*.erl; cp src/nortix.app.src ebin/nortix.app`
Manual run:   `NORTIX_CONFIG=./nortix.json erl -sname nortix -pa ebin -s nortix_app boot`  (needs a node name: Mnesia keeps its disk schema per node)
Memory note: Mnesia disc_copies keeps its tables in RAM; the queue is capped at 5000 messages per user.
