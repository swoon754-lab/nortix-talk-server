%% Storage on Mnesia (disc_copies, built into OTP: no external database). Big things (media, backups) live in files.
-module(nortix_db).
-include("nortix.hrl").
-export([init/0, user_by_phone/1, user_by_id/1, create_user/1, update_card/5, set_fails/3, set_pw/3, delete_user/1,
         recovery_by_lookup/1, recovery_by_account/1, put_recovery/4, put_recovery_sec/5, put_recovery_sec/6, delete_recovery/1,
         acct_sec/1, ensure_acct_sec/2, consume_backup/2,
         twofa_enabled/1, set_twofa_off/2, cancel_twofa_off/1, apply_twofa_off/1, twofa_off_state/1,
         new_session/2, new_session_ex/3, session_user/1, session_info/1, sess_id_of/1,
         del_session/1, del_other_sessions/2, end_other_sessions/2, sess_list/2, sess_del_by_id/3,
         device_by_id/1, devices_of/1, add_device/1, del_device/1,
         bind_session/2, session_dev/1,
         alert_add/3, alerts_unacked/1, alert_ack/2,
         enqueue/2, pending/3, ack/2, board_put/2, board_get/2, lookup_phones/1,
         put_blob/3, init_blob/3, put_blob_chunk/4, stat_blob/1, get_blob/1, get_blob_chunk/3,
         put_backup/2, get_backup/1, purge/0]).

-define(MAXQ, 5000).
-define(USER_QUOTA, 10737418240). %% 10 GB per account
-define(GLOBAL_QUOTA, 23622320128). %% 22 GB across all users (leaves headroom on 29 GB disk)
-define(MAXBLOB_TOTAL, 5905580032). %% 5.5 GB max encrypted size (covers 5 GB plaintext + GCM tags)

init() ->
    Dir = filename:join(nortix_cfg:data_dir(), "mnesia"),
    ok = filelib:ensure_dir(filename:join(Dir, "x")),
    application:set_env(mnesia, dir, Dir),
    case mnesia:create_schema([node()]) of
        ok -> ok;
        {error, {_, {already_exists, _}}} -> ok;
        {error, E} -> error({mnesia_schema, E})
    end,
    ok = mnesia:start(),
    mk(user,        record_info(fields, user),        [phone_hash]),
    mk(session,     record_info(fields, session),     [uid]),
    mk(device,      record_info(fields, device),      [uid]),
    mk(sdev,        record_info(fields, sdev),        [did]),
    mk(queue,       record_info(fields, queue),       [to]),
    mk(board,       record_info(fields, board),       []),
    mk(blob,        record_info(fields, blob),        [owner]),
    mk(counter,     record_info(fields, counter),     []),
    mk(sess_meta,   record_info(fields, sess_meta),   []),
    mk(login_alert, record_info(fields, login_alert), [uid]),
    mk(recovery,    record_info(fields, recovery),    [lookup_hash]),
    mk(acct_sec,    record_info(fields, acct_sec),    []),
    mk(twofa_off,   record_info(fields, twofa_off),   []),
    ok = mnesia:wait_for_tables(
        [user, session, device, sdev, queue, board, blob, counter,
         sess_meta, login_alert, recovery, acct_sec, twofa_off], 60000),
    scrub_sensitive().

mk(Name, Fields, Idx) ->
    case mnesia:create_table(Name, [{attributes, Fields}, {disc_copies, [node()]}, {type, set}, {index, Idx}]) of
        {atomic, ok} -> ok;
        {aborted, {already_exists, _}} -> ok;
        {aborted, R} -> error({mnesia_table, Name, R})
    end.

now_s() -> nortix_util:now_s().

%% Older releases persisted peer IP / GeoIP metadata. Clear it from existing rows; new rows never store it.
scrub_sensitive() ->
    lists:foreach(fun(M) -> ok = mnesia:dirty_write(M#sess_meta{ip = <<>>, city = <<>>, country = <<>>}) end,
                  mnesia:dirty_match_object(#sess_meta{_ = '_'})),
    lists:foreach(fun(A) -> ok = mnesia:dirty_write(A#login_alert{city = <<>>, country = <<>>, ip_mask = <<>>}) end,
                  mnesia:dirty_match_object(#login_alert{_ = '_'})),
    ok.

%% ---------- users ----------
user_by_phone(H) ->
    case mnesia:dirty_index_read(user, H, #user.phone_hash) of [U | _] -> U; [] -> none end.
user_by_id(Id) ->
    case mnesia:dirty_read(user, Id) of [U] -> U; [] -> none end.

create_user(U) ->
    F = fun() ->
            case {mnesia:read(user, U#user.id), mnesia:index_read(user, U#user.phone_hash, #user.phone_hash)} of
                {[], []} -> mnesia:write(U#user{created = now_s()});
                _ -> mnesia:abort(exists)
            end
        end,
    case mnesia:transaction(F) of {atomic, ok} -> ok; _ -> {error, exists} end.

upd(Id, Fun) ->
    F = fun() -> case mnesia:read(user, Id) of [U] -> mnesia:write(Fun(U)); [] -> ok end end,
    {atomic, _} = mnesia:transaction(F),
    ok.

update_card(Id, Dh, Dt, Name, Discover) ->
    upd(Id, fun(U) -> U#user{dh = Dh, dt = Dt, name = Name, discover = Discover} end).
set_fails(Id, Fails, Lock) -> upd(Id, fun(U) -> U#user{fails = Fails, lock_until = Lock} end).
set_pw(Id, Hash, Salt) -> upd(Id, fun(U) -> U#user{pw_hash = Hash, salt = Salt} end).

%% ---------- recovery phrase records / account security ----------
recovery_by_lookup(LookupHash) ->
    case mnesia:dirty_index_read(recovery, LookupHash, #recovery.lookup_hash) of
        [R | _] -> R;
        [] -> none
    end.

recovery_by_account(Uid) ->
    case mnesia:dirty_read(recovery, Uid) of
        [R] -> R;
        [] -> none
    end.

put_recovery(Uid, LookupHash, Blob, Version) when is_integer(Version), Version >= 1 ->
    F = fun() ->
            Existing = case mnesia:read(recovery, Uid) of
                [R] -> R;
                [] -> none
            end,
            case Existing of
                #recovery{version = Old} when Version =< Old ->
                    mnesia:abort(version);
                _ -> ok
            end,
            case mnesia:index_read(recovery, LookupHash, #recovery.lookup_hash) of
                [] -> ok;
                [#recovery{account_id = Uid}] -> ok;
                _ -> mnesia:abort(lookup)
            end,
            mnesia:write(#recovery{account_id = Uid, lookup_hash = LookupHash,
                                   blob = Blob, version = Version, updated = now_s()}),
            ok
        end,
    case mnesia:transaction(F) of
        {atomic, ok} -> ok;
        {aborted, R} -> {error, R}
    end;
put_recovery(_, _, _, _) -> {error, version}.

%% Atomic recovery upload + first-time 2FA state. Returns new backup codes only once.
put_recovery_sec(Uid, LookupHash, Blob, Version, Email) ->
    put_recovery_sec(Uid, LookupHash, Blob, Version, Email, false).

%% Regen = true: when the 2FA state already exists, replace the backup codes and return the new ones.
put_recovery_sec(Uid, LookupHash, Blob, Version, Email, Regen) when is_integer(Version), Version >= 1 ->
    try nortix_sec:encrypt_email(Email) of
        Ct ->
            {Codes, Hashes} = nortix_sec:new_backup_codes(),
            F = fun() ->
                    NewCodes = case mnesia:read(acct_sec, Uid) of
                        [] ->
                            mnesia:write(#acct_sec{uid = Uid, email_ct = Ct, twofa = true,
                                                   backup_codes = Hashes, updated = now_s()}),
                            Codes;
                        [S] when Regen ->
                            mnesia:write(S#acct_sec{backup_codes = Hashes, updated = now_s()}),
                            Codes;
                        [_] -> []
                    end,
                    case mnesia:read(recovery, Uid) of
                        [#recovery{version = Old}] when Version =< Old -> mnesia:abort(version);
                        _ -> ok
                    end,
                    case mnesia:index_read(recovery, LookupHash, #recovery.lookup_hash) of
                        [] -> ok;
                        [#recovery{account_id = Uid}] -> ok;
                        _ -> mnesia:abort(lookup)
                    end,
                    mnesia:write(#recovery{account_id = Uid, lookup_hash = LookupHash,
                                           blob = Blob, version = Version, updated = now_s()}),
                    {ok, NewCodes}
                end,
            case mnesia:transaction(F) of
                {atomic, {ok, NewCodes}} -> {ok, NewCodes};
                {aborted, R} -> {error, R}
            end
    catch _:_ -> {error, email_key} end;
put_recovery_sec(_, _, _, _, _, _) -> {error, version}.

delete_recovery(Uid) ->
    mnesia:dirty_delete(recovery, Uid),
    cancel_twofa_off(Uid),
    ok.

acct_sec(Uid) ->
    case mnesia:dirty_read(acct_sec, Uid) of
        [S] -> S;
        [] -> #acct_sec{uid = Uid}
    end.

%% Creates the 2FA state on first recovery upload and returns the one-time backup codes.
ensure_acct_sec(Uid, Email) ->
    F = fun() ->
            case mnesia:read(acct_sec, Uid) of
                [S] -> {existing, S, []};
                [] ->
                    Ct = nortix_sec:encrypt_email(Email),
                    {Codes, Hashes} = nortix_sec:new_backup_codes(),
                    S = #acct_sec{uid = Uid, email_ct = Ct, twofa = true,
                                  backup_codes = Hashes, updated = now_s()},
                    mnesia:write(S),
                    {new, S, Codes}
            end
        end,
    case mnesia:transaction(F) of
        {atomic, {new, _S, Codes}} -> {new, Codes};
        {atomic, {existing, _S, []}} -> {existing, []};
        {aborted, _} -> {error, acct_sec}
    end.

consume_backup(Uid, Code) ->
    F = fun() ->
            case mnesia:read(acct_sec, Uid) of
                [#acct_sec{backup_codes = Hs} = S] ->
                    case nortix_sec:verify_backup(Code, Hs) of
                        {true, Rest} ->
                            mnesia:write(S#acct_sec{backup_codes = Rest, updated = now_s()}),
                            true;
                        false -> false
                    end;
                [] -> false
            end
        end,
    case mnesia:transaction(F) of
        {atomic, true} -> true;
        _ -> false
    end.

twofa_enabled(Uid) ->
    case mnesia:dirty_read(acct_sec, Uid) of
        [#acct_sec{twofa = T}] -> T;
        [] -> true
    end.

set_twofa_off(Uid, Deadline) ->
    mnesia:dirty_write(#twofa_off{uid = Uid, deadline = Deadline, requested = now_s()}),
    ok.

cancel_twofa_off(Uid) ->
    mnesia:dirty_delete(twofa_off, Uid),
    ok.

twofa_off_state(Uid) ->
    case mnesia:dirty_read(twofa_off, Uid) of
        [#twofa_off{deadline = D}] when D > 0 -> {pending, D};
        _ -> none
    end.

%% Called lazily; turns twofa off when the 7-day deadline has passed.
apply_twofa_off(Uid) ->
    Now = now_s(),
    F = fun() ->
            case mnesia:read(twofa_off, Uid) of
                [#twofa_off{deadline = D}] when D > 0, D =< Now ->
                    case mnesia:read(acct_sec, Uid) of
                        [S] -> mnesia:write(S#acct_sec{twofa = false, updated = Now});
                        [] -> ok
                    end,
                    mnesia:delete({twofa_off, Uid}),
                    applied;
                [#twofa_off{deadline = D}] when D > 0 -> {pending, D};
                _ -> none
            end
        end,
    case mnesia:transaction(F) of
        {atomic, R} -> R;
        _ -> none
    end.

delete_user(Id) ->
    mnesia:dirty_delete(twofa_off, Id),
    [del_device(D#device.id) || D <- mnesia:dirty_index_read(device, Id, #device.uid)],
    [begin mnesia:dirty_delete(session, S#session.tok), mnesia:dirty_delete(sess_meta, S#session.tok) end
     || S <- mnesia:dirty_index_read(session, Id, #session.uid)],
    [mnesia:dirty_delete(login_alert, A#login_alert.id) || A <- mnesia:dirty_index_read(login_alert, Id, #login_alert.uid)],
    [mnesia:dirty_delete(queue, Q#queue.seq) || Q <- mnesia:dirty_index_read(queue, Id, #queue.to)],
    [begin file:delete(blob_path(B#blob.id)), mnesia:dirty_delete(blob, B#blob.id) end
     || B <- mnesia:dirty_index_read(blob, Id, #blob.owner)],
    file:delete(backup_path(Id)),
    mnesia:dirty_delete(recovery, Id),
    mnesia:dirty_delete(acct_sec, Id),
    mnesia:dirty_delete(user, Id),
    ok.

%% ---------- sessions (only the SHA-256 of the token is stored) ----------
sess_id(TokHash) -> nortix_util:sha256_hex(<<"sid|", TokHash/binary>>).
sess_id_of(Tok) when is_binary(Tok), byte_size(Tok) > 0 -> sess_id(nortix_util:sha256_hex(Tok));
sess_id_of(_) -> <<>>.

new_session(Uid, Dev) ->
    new_session_ex(Uid, Dev, #{}).

new_session_ex(Uid, Dev, Meta) ->
    Tok = nortix_util:rand_hex(32),
    TH = nortix_util:sha256_hex(Tok),
    Now = now_s(),
    ok = mnesia:dirty_write(#session{tok = TH, uid = Uid, device = Dev, created = Now, last = Now}),
    SM = #sess_meta{
        tok = TH,
        kind = maps:get(kind, Meta, <<"app">>),
        did = maps:get(did, Meta, <<>>)
    },
    ok = mnesia:dirty_write(SM),
    Tok.

session_info(Tok) when is_binary(Tok), byte_size(Tok) > 0 ->
    TH = nortix_util:sha256_hex(Tok),
    Now = now_s(),
    case mnesia:dirty_read(session, TH) of
        [S] ->
            Meta = case mnesia:dirty_read(sess_meta, TH) of
                [M] -> M;
                [] -> #sess_meta{tok = TH}
            end,
            case Now - S#session.last > 60 of
                true -> mnesia:dirty_write(S#session{last = Now});
                false -> ok
            end,
            {ok, S, Meta};
        [] -> none
    end;
session_info(_) -> none.

session_user(Tok) ->
    case session_info(Tok) of
        {ok, S, _} -> {ok, S#session.uid};
        none -> none
    end.

del_session_hash(TH) ->
    mnesia:dirty_delete(session, TH),
    mnesia:dirty_delete(sdev, TH),
    mnesia:dirty_delete(sess_meta, TH),
    ok.

del_session(Tok) when is_binary(Tok) ->
    del_session_hash(nortix_util:sha256_hex(Tok));
del_session(_) -> ok.

del_other_sessions(Uid, KeepTok) ->
    Keep = nortix_util:sha256_hex(KeepTok),
    [begin
         nortix_hub:kick_tok(S#session.tok),
         del_session_hash(S#session.tok)
     end
     || S <- mnesia:dirty_index_read(session, Uid, #session.uid),
        S#session.tok =/= Keep,
        mnesia:dirty_read(sdev, S#session.tok) =:= []],      %% sessions of linked devices stay
    ok.

end_other_sessions(Uid, KeepTok) ->
    Keep = nortix_util:sha256_hex(KeepTok),
    [begin
         nortix_hub:kick_tok(S#session.tok),
         case mnesia:dirty_read(sdev, S#session.tok) of
             [#sdev{did = Did}] when Did =/= <<"pending">>, Did =/= <<>> ->
                 nortix_hub:kick_all(Did, undefined),
                 del_device(Did);
             _ -> ok
         end,
         del_session_hash(S#session.tok)
     end
     || S <- mnesia:dirty_index_read(session, Uid, #session.uid),
        S#session.tok =/= Keep],
    ok.

sess_list(Uid, CurTok) ->
    CurH = nortix_util:sha256_hex(CurTok),
    Items = lists:map(
      fun(#session{tok = TH, device = Dev, created = Cr, last = La}) ->
          Meta = case mnesia:dirty_read(sess_meta, TH) of
              [M] -> M;
              [] -> #sess_meta{tok = TH}
          end,
          Did = case Meta#sess_meta.did of
              <<>> -> case mnesia:dirty_read(sdev, TH) of [#sdev{did = D}] -> D; [] -> <<>> end;
              D0 -> D0
          end,
          #{
              id => sess_id(TH),
              device => Dev,
              kind => Meta#sess_meta.kind,
              city => <<>>,
              country => <<>>,
              ip => <<>>,
              created => Cr * 1000,
              last => La * 1000,
              did => Did,
              current => (TH =:= CurH)
          }
      end, mnesia:dirty_index_read(session, Uid, #session.uid)),
    lists:sort(fun(A, B) ->
        case {maps:get(current, A), maps:get(current, B)} of
            {true, false} -> true;
            {false, true} -> false;
            _ -> maps:get(created, A, 0) >= maps:get(created, B, 0)
        end
    end, Items).

sess_del_by_id(Uid, Sid, CurTok) ->
    CurH = nortix_util:sha256_hex(CurTok),
    Matches = [S || S <- mnesia:dirty_index_read(session, Uid, #session.uid),
                    sess_id(S#session.tok) =:= Sid,
                    S#session.tok =/= CurH],
    case Matches of
        [#session{tok = TH} | _] ->
            nortix_hub:kick_tok(TH),
            case mnesia:dirty_read(sdev, TH) of
                [#sdev{did = Did}] when Did =/= <<"pending">>, Did =/= <<>> ->
                    nortix_hub:kick_all(Did, undefined),
                    del_device(Did);
                _ -> ok
            end,
            del_session_hash(TH),
            ok;
        [] -> {error, <<"notfound">>}
    end.

%% ---------- linked devices ----------
device_by_id(Id) ->
    case mnesia:dirty_read(device, Id) of [D] -> D; [] -> none end.
devices_of(Uid) ->
    lists:keysort(#device.created, mnesia:dirty_index_read(device, Uid, #device.uid)).
add_device(D) -> ok = mnesia:dirty_write(D#device{created = now_s()}).
del_device(Id) ->
    [mnesia:dirty_delete(queue, Q#queue.seq) || Q <- mnesia:dirty_index_read(queue, Id, #queue.to)],
    [begin
         nortix_hub:kick_tok(B#sdev.tok),
         mnesia:dirty_delete(session, B#sdev.tok),
         mnesia:dirty_delete(sess_meta, B#sdev.tok),
         mnesia:dirty_delete(sdev, B#sdev.tok)
     end || B <- mnesia:dirty_index_read(sdev, Id, #sdev.did)],
    mnesia:dirty_delete(device, Id),
    ok.

bind_session(Tok, Did) ->
    TH = nortix_util:sha256_hex(Tok),
    ok = mnesia:dirty_write(#sdev{tok = TH, did = Did}),
    case mnesia:dirty_read(sess_meta, TH) of
        [M] -> mnesia:dirty_write(M#sess_meta{did = Did});
        [] -> ok
    end.
session_dev(Tok) when is_binary(Tok) ->
    case mnesia:dirty_read(sdev, nortix_util:sha256_hex(Tok)) of [#sdev{did = D}] -> D; [] -> undefined end;
session_dev(_) -> undefined.

%% ---------- login alerts (MainActivity top banner like Telegram) ----------
alert_add(Uid, Dev, SessTok) ->
    Id = nortix_util:rand_hex(12),
    Sid = sess_id_of(SessTok),
    Rec = #login_alert{
        id = Id, uid = Uid, ts = now_s(),
        device = Dev, sess_id = Sid, ack = false
    },
    ok = mnesia:dirty_write(Rec),
    %% keep only newest 20 alerts per user
    All = lists:sort(fun(A, B) -> A#login_alert.ts >= B#login_alert.ts end,
                     mnesia:dirty_index_read(login_alert, Uid, #login_alert.uid)),
    case length(All) > 20 of
        true -> [mnesia:dirty_delete(login_alert, X#login_alert.id) || X <- lists:nthtail(20, All)];
        false -> ok
    end,
    alert_to_map(Rec).

alert_to_map(#login_alert{id = Id, ts = Ts, device = Dev, sess_id = Sid}) ->
    #{id => Id, ts => Ts * 1000, device => Dev, sess_id => Sid}.

alerts_unacked(Uid) ->
    Now = now_s(),
    Cut = Now - 7 * 86400,
    L = [alert_to_map(A) || A <- mnesia:dirty_index_read(login_alert, Uid, #login_alert.uid),
                             A#login_alert.ack =:= false, A#login_alert.ts >= Cut],
    lists:sort(fun(A, B) -> maps:get(ts, A, 0) >= maps:get(ts, B, 0) end, L).

alert_ack(Uid, <<"all">>) ->
    [mnesia:dirty_write(A#login_alert{ack = true}) || A <- mnesia:dirty_index_read(login_alert, Uid, #login_alert.uid), A#login_alert.ack =:= false],
    ok;
alert_ack(Uid, Aid) ->
    case mnesia:dirty_read(login_alert, Aid) of
        [#login_alert{uid = Uid} = A] -> mnesia:dirty_write(A#login_alert{ack = true});
        _ -> ok
    end,
    ok.

%% ---------- mailbox queue ----------
enqueue(To, Wire) ->
    Items = mnesia:dirty_index_read(queue, To, #queue.to),
    case length(Items) >= ?MAXQ of
        true -> [mnesia:dirty_delete(queue, Q#queue.seq) || Q <- lists:sublist(lists:keysort(#queue.seq, Items), 100)];
        false -> ok
    end,
    Seq = mnesia:dirty_update_counter(counter, queue, 1),
    ok = mnesia:dirty_write(#queue{seq = Seq, to = To, wire = Wire, ts = now_s()}),
    Seq.

pending(To, After, Limit) ->
    L = [Q || Q <- mnesia:dirty_index_read(queue, To, #queue.to), Q#queue.seq > After],
    [{Q#queue.seq, Q#queue.wire} || Q <- lists:sublist(lists:keysort(#queue.seq, L), Limit)].

ack(To, Seqs) ->
    [case mnesia:dirty_read(queue, S) of
         [#queue{to = To}] -> mnesia:dirty_delete(queue, S);
         _ -> ok
     end || S <- Seqs],
    ok.

%% ---------- public boards (people directory, public groups) ----------
board_put(Topic, Wire) ->
    mnesia:dirty_write(#board{key = {Topic, nortix_util:sha256_hex(Wire)}, wire = Wire, ts = now_s()}).

board_get(Topic, Limit) ->
    L = mnesia:dirty_select(board, [{#board{key = {Topic, '_'}, wire = '$1', ts = '$2'}, [], [{{'$2', '$1'}}]}]),
    [W || {_, W} <- lists:sublist(lists:reverse(lists:sort(L)), Limit)].

%% ---------- phone lookup ----------
lookup_phones(Hs) ->
    lists:flatmap(
      fun(H) ->
          case user_by_phone(H) of
              #user{discover = true} = U ->
                  [#{h => H, id => U#user.id, sp => U#user.sp, dh => U#user.dh, dt => U#user.dt, n => U#user.name}];
              _ -> []
          end
      end, Hs).

%% ---------- encrypted media (the key never reaches the server) ----------
blob_path(Id) ->
    S = binary_to_list(Id),
    filename:join([nortix_cfg:data_dir(), "blobs", lists:sublist(S, 2), S]).
backup_path(Uid) -> filename:join([nortix_cfg:data_dir(), "backups", binary_to_list(Uid)]).

put_blob(Owner, Data, TtlSec) ->
    case init_blob(Owner, byte_size(Data), TtlSec) of
        {ok, Id} ->
            ok = file:write_file(blob_path(Id), Data),
            {ok, Id};
        Err -> Err
    end.

init_blob(Owner, Size, TtlSec) when is_integer(Size), Size > 0, Size =< ?MAXBLOB_TOTAL ->
    Now = now_s(),
    Used = lists:sum([B#blob.size || B <- mnesia:dirty_index_read(blob, Owner, #blob.owner), B#blob.exp > Now]),
    case Used + Size > ?USER_QUOTA of
        true -> {error, quota};
        false ->
            AllBlobs = mnesia:dirty_select(blob, [{#blob{id = '$1', size = '$2', exp = '$3', _ = '_'}, [], [{{'$1', '$2', '$3'}}]}]),
            Total = lists:sum([Sz || {_, Sz, Ex} <- AllBlobs, Ex > Now]),
            case Total + Size > ?GLOBAL_QUOTA of
                true ->
                    purge(),
                    All2 = mnesia:dirty_select(blob, [{#blob{id = '$1', size = '$2', exp = '$3', _ = '_'}, [], [{{'$1', '$2', '$3'}}]}]),
                    Total2 = lists:sum([Sz || {_, Sz, Ex} <- All2, Ex > Now]),
                    case Total2 + Size > ?GLOBAL_QUOTA of
                        true -> {error, quota};
                        false -> alloc_blob(Owner, Size, TtlSec, Now)
                    end;
                false -> alloc_blob(Owner, Size, TtlSec, Now)
            end
    end;
init_blob(_, _, _) -> {error, bad}.

alloc_blob(Owner, Size, TtlSec, Now) ->
    Id = nortix_util:rand_hex(16), P = blob_path(Id),
    ok = filelib:ensure_dir(P),
    ok = file:write_file(P, <<>>),
    EffTtl = case Size > 104857600 of true -> min(TtlSec, 7 * 86400); false -> TtlSec end,
    ok = mnesia:dirty_write(#blob{id = Id, owner = Owner, size = Size, exp = Now + EffTtl}),
    {ok, Id}.

put_blob_chunk(Owner, Id, Offset, Chunk) when is_integer(Offset), Offset >= 0, is_binary(Chunk) ->
    case nortix_util:is_hex(Id, 32) of
        false -> {error, bad};
        true ->
            case mnesia:dirty_read(blob, Id) of
                [#blob{owner = Owner, exp = Exp, size = MaxSz}] ->
                    case Exp > now_s() andalso Offset + byte_size(Chunk) =< MaxSz + 65536 of
                        true ->
                            P = blob_path(Id),
                            case file:open(P, [read, write, binary, raw]) of
                                {ok, Fd} ->
                                    Res = file:pwrite(Fd, Offset, Chunk),
                                    file:close(Fd),
                                    Res;
                                E -> E
                            end;
                        false -> {error, bad}
                    end;
                _ -> {error, bad}
            end
    end;
put_blob_chunk(_, _, _, _) -> {error, bad}.

stat_blob(Id) ->
    case nortix_util:is_hex(Id, 32) of
        false -> {error, bad};
        true ->
            case mnesia:dirty_read(blob, Id) of
                [#blob{exp = Exp}] ->
                    case Exp > now_s() of
                        true -> {ok, filelib:file_size(blob_path(Id))};
                        false -> {error, gone}
                    end;
                _ -> {error, gone}
            end
    end.

get_blob(Id) ->
    case nortix_util:is_hex(Id, 32) of
        false -> {error, bad};
        true ->
            case mnesia:dirty_read(blob, Id) of
                [#blob{exp = Exp}] ->
                    case Exp > now_s() of
                        true -> file:read_file(blob_path(Id));
                        false -> {error, gone}
                    end;
                _ -> {error, gone}
            end
    end.

get_blob_chunk(Id, Offset, Len) when is_integer(Offset), Offset >= 0, is_integer(Len), Len > 0, Len =< 4194304 ->
    case nortix_util:is_hex(Id, 32) of
        false -> {error, bad};
        true ->
            case mnesia:dirty_read(blob, Id) of
                [#blob{exp = Exp}] ->
                    case Exp > now_s() of
                        true ->
                            case file:open(blob_path(Id), [read, binary, raw]) of
                                {ok, Fd} ->
                                    Res = file:pread(Fd, Offset, Len),
                                    file:close(Fd),
                                    case Res of
                                        {ok, Data} -> {ok, Data};
                                        eof -> {ok, <<>>};
                                        E -> E
                                    end;
                                _ -> {error, gone}
                            end;
                        false -> {error, gone}
                    end;
                _ -> {error, gone}
            end
    end;
get_blob_chunk(_, _, _) -> {error, bad}.

%% ---------- account backup (opaque, encrypted on the phone with the user's password) ----------
put_backup(Uid, Data) ->
    P = backup_path(Uid),
    ok = filelib:ensure_dir(P),
    ok = file:write_file(P, Data).
get_backup(Uid) ->
    case file:read_file(backup_path(Uid)) of {ok, B} -> B; _ -> <<>> end.

%% ---------- housekeeping ----------
purge() ->
    Now = now_s(),
    QCut = Now - 30 * 86400,
    [mnesia:dirty_delete(queue, S) ||
        S <- mnesia:dirty_select(queue, [{#queue{seq = '$1', ts = '$2', _ = '_'}, [{'<', '$2', QCut}], ['$1']}])],
    BCut = Now - 4 * 86400,
    [mnesia:dirty_delete(board, K) ||
        K <- mnesia:dirty_select(board, [{#board{key = '$1', ts = '$2', _ = '_'}, [{'<', '$2', BCut}], ['$1']}])],
    [begin file:delete(blob_path(I)), mnesia:dirty_delete(blob, I) end ||
        I <- mnesia:dirty_select(blob, [{#blob{id = '$1', exp = '$2', _ = '_'}, [{'<', '$2', Now}], ['$1']}])],
    ACut = Now - 14 * 86400,
    [mnesia:dirty_delete(login_alert, I) ||
        I <- mnesia:dirty_select(login_alert, [{#login_alert{id = '$1', ts = '$2', _ = '_'}, [{'<', '$2', ACut}], ['$1']}])],
    lists:foreach(
      fun(Topic) ->
          L = mnesia:dirty_select(board, [{#board{key = {Topic, '$1'}, ts = '$2', _ = '_'}, [], [{{'$2', '$1'}}]}]),
          Old = lists:nthtail(min(20000, length(L)), lists:reverse(lists:sort(L))),
          [mnesia:dirty_delete(board, {Topic, K}) || {_, K} <- Old]
      end, [<<"people-v1">>, <<"pubdir-v1">>]),
    ok.
