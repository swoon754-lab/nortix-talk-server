-record(user, {id, phone_hash, email, pw_hash, salt, sp, dh, dt = 0, name = <<>>,
               discover = true, fails = 0, lock_until = 0, created = 0}).
-record(session, {tok, uid, device, created, last}).
%% Linked devices (desktop apps, 2nd phones): own keys, own mailbox. cert = signature of the account key.
-record(device, {id, uid, sp, dh, dt = 0, name = <<>>, cert = <<>>, ts = 0, created = 0}).
%% session (token hash) -> the linked device that owns it
-record(sdev, {tok, did}).
-record(queue, {seq, to, wire, ts}).
-record(board, {key, wire, ts}).
-record(blob, {id, owner, size, exp}).
-record(counter, {key, val}).

%% Extended metadata per session token hash (app | dev, bound did). Legacy ip/city/country stay blank and are scrubbed at startup.
-record(sess_meta, {tok, kind = <<"app">>, ip = <<>>, city = <<>>, country = <<>>, did = <<>>}).
%% Persistent unacknowledged login alerts shown as a banner on top of the main screen. Legacy city/country/ip_mask stay blank and are scrubbed at startup.
-record(login_alert, {id, uid, ts = 0, device = <<>>, city = <<>>, country = <<>>, ip_mask = <<>>, sess_id = <<>>, ack = false}).
%% Recovery record: lookup_hash = sha256("nx-rec-lookup|" + lookup token). One record per account.
-record(recovery, {account_id, lookup_hash, blob = <<>>, version = 1, updated = 0}).
%% Per-account 2FA state. email_ct is AES-256-GCM ciphertext, never plaintext.
-record(acct_sec, {uid, email_ct = <<>>, twofa = true, backup_codes = [], updated = 0}).
%% Delayed 2FA disable (7 days after confirmation; can be cancelled from a trusted device).
-record(twofa_off, {uid, deadline = 0, requested = 0}).
