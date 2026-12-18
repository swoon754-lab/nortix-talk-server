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

%% Extended metadata per session token hash (app | dev, GeoIP city/country, bound did)
-record(sess_meta, {tok, kind = <<"app">>, ip = <<>>, city = <<>>, country = <<>>, did = <<>>}).
%% Persistent unacknowledged login alerts shown as a banner on top of the main screen
-record(login_alert, {id, uid, ts = 0, device = <<>>, city = <<>>, country = <<>>, ip_mask = <<>>, sess_id = <<>>, ack = false}).
