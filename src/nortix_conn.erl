%% One Erlang process per TLS connection.
%% Client -> server: JSON object with "op" and "rid".  Server -> client: {"rid","ok",...} answers and pushes
%% {"op":"msg","seq":N,"wire":"..."} / {"op":"kicked"} / {"op":"login_alert",...}.
-module(nortix_conn).
-include("nortix.hrl").
-export([start/0]).

-record(st, {sock, ip, uid, mb, tok, master = false, sendn = 0, sendt = 0}).
-define(MAXDEV, 5).
-define(MAXF, 25165824).         %% 24 MB after login (64 KB before)
-define(MAXWIRE, 71680).
-define(MAXBLOB, 17825792).
-define(MAXCHUNK, 4194304).      %% 4 MB raw chunk per streaming RPC
-define(MAXBLOB_TOTAL, 5905580032). %% 5.5 GB max encrypted file size
-define(MAXBACKUP, 25165824).

start() ->
    receive {socket, TS} -> run(TS) after 10000 -> ok end.

run(TS) ->
    case ssl:handshake(TS, 15000) of
        {ok, S} ->
            Ip = case ssl:peername(S) of {ok, {A, _}} -> list_to_binary(inet:ntoa(A)); _ -> <<"?">> end,
            ssl:setopts(S, [{active, once}]),
            try loop(#st{sock = S, ip = Ip})
            catch C:E:Stk -> logger:warning("connection ~s closed: ~p:~p ~p", [Ip, C, E, Stk])
            after
                case get(mb) of undefined -> ok; U -> nortix_hub:online_del(U, self()) end,
                case get(th) of undefined -> ok; TH -> nortix_hub:tok_del(TH, self()) end,
                catch ssl:close(S)
            end;
        Other -> logger:warning("tls handshake failed: ~p", [Other]), catch ssl:close(TS), ok
    end.

loop(#st{sock = S} = St) ->
    receive
        {ssl, S, Data} ->
            case handle(Data, St) of
                {ok, St2} -> ssl:setopts(S, [{active, once}]), loop(St2);
                stop -> ok
            end;
        {ssl_closed, S} -> ok;
        {ssl_error, S, _} -> ok;
        {push, Map} ->
            case process_info(self(), message_queue_len) of
                {_, N} when N > 3000 -> ok;
                _ -> send(St, Map), loop(St)
            end;
        flush when St#st.mb =/= undefined -> flush(St, St#st.mb, 0), loop(St);
        kick -> send(St, #{op => kicked}), timer:sleep(300), ok;
        _ -> loop(St)
    after 110000 -> ok
    end.

send(#st{sock = S}, Map) -> ssl:send(S, json:encode(Map)).
rid(R) -> case maps:get(<<"rid">>, R, 0) of I when is_integer(I) -> I; _ -> 0 end.
rep(St, R, Ok, Extra) -> send(St, maps:merge(#{rid => rid(R), ok => Ok}, Extra)).

g(R, K) -> case maps:get(K, R, <<>>) of B when is_binary(B) -> B; _ -> <<>> end.
gi(R, K) -> case maps:get(K, R, 0) of I when is_integer(I) -> I; _ -> 0 end.

chk(true, _) -> ok;
chk(_, Code) -> throw({err, Code}).

guarded(St, R, Fun) ->
    try Fun() of
        ok -> rep(St, R, true, #{});
        Extra when is_map(Extra) -> rep(St, R, true, Extra)
    catch
        throw:{err, C} -> rep(St, R, false, #{err => C});
        error:Why:Stk -> logger:warning("op ~p failed: ~p ~p", [g(R, <<"op">>), Why, Stk]),
                         rep(St, R, false, #{err => <<"bad">>})
    end,
    {ok, St}.

handle(Data, St) ->
    R = json:decode(Data),
    true = is_map(R),
    dispatch(g(R, <<"op">>), R, St).

%% ---------------- before login ----------------
dispatch(<<"ping">>, R, St) -> rep(St, R, true, #{t => erlang:system_time(millisecond)}), {ok, St};
dispatch(<<"reg1">>, R, St) -> guarded(St, R, fun() -> reg1(R, St) end);
dispatch(<<"reg2">>, R, St) -> guarded(St, R, fun() -> reg2(R, St) end);
dispatch(<<"log1">>, R, St) -> guarded(St, R, fun() -> log1(R, St) end);
dispatch(<<"log2">>, R, St) -> guarded(St, R, fun() -> log2(R, St) end);
dispatch(<<"auth">>, R, St) -> auth(R, St);
dispatch(_, R, #st{uid = undefined} = St) -> rep(St, R, false, #{err => <<"auth">>}), {ok, St};

%% ---------------- after login ----------------
dispatch(<<"send">>, R, St) -> send_op(R, St);
dispatch(<<"ack">>, R, #st{mb = MB} = St) when MB =/= undefined ->
    nortix_db:ack(MB, [S || S <- maps:get(<<"seqs">>, R, []), is_integer(S)]), {ok, St};
dispatch(<<"dev_req">>, R, St) -> guarded(St, R, fun() -> dev_req(R, St) end);
dispatch(<<"dev_status">>, R, St) -> guarded(St, R, fun() -> dev_status(R, St) end);
dispatch(<<"dev_pending">>, R, St) -> guarded(St, R, fun() -> dev_pending(St) end);
dispatch(<<"dev_add">>, R, St) -> guarded(St, R, fun() -> dev_add(R, St) end);
dispatch(<<"dev_list">>, R, St) -> guarded(St, R, fun() -> dev_list(R, St) end);
dispatch(<<"dev_del">>, R, St) -> guarded(St, R, fun() -> dev_del(R, St) end);

dispatch(<<"sess_list">>, R, #st{uid = Uid, tok = Tok} = St) ->
    guarded(St, R, fun() -> #{sessions => nortix_db:sess_list(Uid, Tok)} end);
dispatch(<<"sess_del">>, R, #st{uid = Uid, tok = Tok, master = M} = St) ->
    guarded(St, R, fun() ->
        chk(M, <<"session">>),
        case nortix_db:sess_del_by_id(Uid, g(R, <<"id">>), Tok) of
            ok -> ok;
            {error, E} -> throw({err, E})
        end end);
dispatch(<<"sess_end_others">>, R, #st{uid = Uid, tok = Tok, master = M} = St) ->
    guarded(St, R, fun() ->
        chk(M, <<"session">>),
        nortix_db:end_other_sessions(Uid, Tok), ok end);
dispatch(<<"alerts_get">>, R, #st{uid = Uid} = St) ->
    guarded(St, R, fun() -> #{alerts => nortix_db:alerts_unacked(Uid)} end);
dispatch(<<"alert_ack">>, R, #st{uid = Uid} = St) ->
    guarded(St, R, fun() -> nortix_db:alert_ack(Uid, g(R, <<"id">>)), ok end);

%% account-level & primary-only operations
dispatch(Op, R, #st{master = false} = St)
  when Op =:= <<"card_put">>; Op =:= <<"backup_put">>; Op =:= <<"change_pw">>;
       Op =:= <<"activate">>; Op =:= <<"delete_account">> ->
    rep(St, R, false, #{err => <<"session">>}), {ok, St};
dispatch(<<"activate">>, R, #st{uid = Uid, tok = Tok} = St) ->
    nortix_db:del_other_sessions(Uid, Tok), nortix_hub:kick_all(Uid, self()),
    rep(St, R, true, #{}), {ok, St};
dispatch(<<"board_put">>, R, St) ->
    guarded(St, R, fun() ->
        T = g(R, <<"topic">>), W = g(R, <<"wire">>),
        chk(topic_ok(T) andalso W =/= <<>> andalso byte_size(W) =< 8192, <<"bad">>),
        nortix_db:board_put(T, W), ok end);
dispatch(<<"board_get">>, R, St) ->
    guarded(St, R, fun() ->
        T = g(R, <<"topic">>), chk(topic_ok(T), <<"bad">>),
        #{items => nortix_db:board_get(T, 5000)} end);
dispatch(<<"blob_put">>, R, #st{uid = Uid} = St) ->
    guarded(St, R, fun() ->
        Raw = try base64:decode(g(R, <<"data">>)) catch _:_ -> <<>> end,
        chk(Raw =/= <<>> andalso byte_size(Raw) =< ?MAXBLOB, <<"bad">>),
        case nortix_db:put_blob(Uid, Raw, 14 * 86400) of
            {ok, Id} -> #{bid => Id};
            {error, _} -> throw({err, <<"quota">>})
        end end);
dispatch(<<"blob_init">>, R, #st{uid = Uid} = St) ->
    guarded(St, R, fun() ->
        Size = gi(R, <<"size">>),
        chk(Size > 0 andalso Size =< ?MAXBLOB_TOTAL, <<"bad">>),
        case nortix_db:init_blob(Uid, Size, 14 * 86400) of
            {ok, Id} -> #{bid => Id};
            {error, bad} -> throw({err, <<"bad">>});
            {error, _} -> throw({err, <<"quota">>})
        end end);
dispatch(<<"blob_chunk_put">>, R, #st{uid = Uid} = St) ->
    guarded(St, R, fun() ->
        Id = g(R, <<"id">>),
        Off = gi(R, <<"off">>),
        Raw = try base64:decode(g(R, <<"data">>)) catch _:_ -> <<>> end,
        chk(Raw =/= <<>> andalso byte_size(Raw) =< ?MAXCHUNK, <<"bad">>),
        case nortix_db:put_blob_chunk(Uid, Id, Off, Raw) of
            ok -> ok;
            _ -> throw({err, <<"bad">>})
        end end);
dispatch(<<"blob_stat">>, R, St) ->
    guarded(St, R, fun() ->
        case nortix_db:stat_blob(g(R, <<"id">>)) of
            {ok, Size} -> #{size => Size};
            _ -> throw({err, <<"gone">>})
        end end);
dispatch(<<"blob_get">>, R, St) ->
    guarded(St, R, fun() ->
        case nortix_db:get_blob(g(R, <<"id">>)) of
            {ok, Bin} -> #{data => base64:encode(Bin)};
            _ -> throw({err, <<"gone">>})
        end end);
dispatch(<<"blob_chunk_get">>, R, St) ->
    guarded(St, R, fun() ->
        Id = g(R, <<"id">>),
        Off = gi(R, <<"off">>),
        Len = gi(R, <<"len">>),
        chk(Off >= 0 andalso Len > 0 andalso Len =< ?MAXCHUNK, <<"bad">>),
        case nortix_db:get_blob_chunk(Id, Off, Len) of
            {ok, Bin} -> #{data => base64:encode(Bin)};
            _ -> throw({err, <<"gone">>})
        end end);
dispatch(<<"card_put">>, R, #st{uid = Uid} = St) ->
    guarded(St, R, fun() ->
        #user{discover = D0} = nortix_db:user_by_id(Uid),
        Dh = g(R, <<"dh">>),
        chk(byte_size(Dh) > 0 andalso byte_size(Dh) =< 200, <<"bad">>),
        D = case maps:get(<<"public">>, R, undefined) of B when is_boolean(B) -> B; _ -> D0 end,
        nortix_db:update_card(Uid, Dh, gi(R, <<"dt">>), nortix_util:cut(g(R, <<"name">>), 80), D), ok end);
dispatch(<<"lookup">>, R, #st{uid = Uid} = St) ->
    guarded(St, R, fun() ->
        Ph = case maps:get(<<"phones">>, R, []) of L when is_list(L) -> L; _ -> [] end,
        chk(Ph =/= [] andalso length(Ph) =< 50 andalso nortix_hub:allow(<<"lk|", Uid/binary>>, 8, 3600), <<"rate">>),
        #{found => nortix_db:lookup_phones([H || H <- Ph, nortix_util:is_hex(H, 64)])} end);
dispatch(<<"backup_put">>, R, #st{uid = Uid} = St) ->
    guarded(St, R, fun() ->
        Raw = try base64:decode(g(R, <<"data">>)) catch _:_ -> <<>> end,
        chk(Raw =/= <<>> andalso byte_size(Raw) =< ?MAXBACKUP, <<"bad">>),
        nortix_db:put_backup(Uid, Raw), ok end);
dispatch(<<"change_pw">>, R, #st{uid = Uid} = St) ->
    guarded(St, R, fun() ->
        U = nortix_db:user_by_id(Uid), New = g(R, <<"npwk">>),
        chk(U =/= none andalso byte_size(New) >= 20 andalso byte_size(New) =< 120 andalso
            nortix_util:eq(nortix_util:hash_pw(g(R, <<"pwk">>), U#user.salt), U#user.pw_hash), <<"pw">>),
        Salt = crypto:strong_rand_bytes(16),
        nortix_db:set_pw(Uid, nortix_util:hash_pw(New, Salt), Salt), ok end);
dispatch(<<"logout">>, R, #st{tok = Tok} = St) ->
    nortix_db:del_session(Tok), rep(St, R, true, #{}), stop;
dispatch(<<"delete_account">>, R, #st{uid = Uid} = St) ->
    U = nortix_db:user_by_id(Uid),
    case U =/= none andalso nortix_util:eq(nortix_util:hash_pw(g(R, <<"pwk">>), U#user.salt), U#user.pw_hash) of
        true -> nortix_hub:kick_all(Uid, self()), nortix_db:delete_user(Uid), rep(St, R, true, #{}), stop;
        false -> rep(St, R, false, #{err => <<"pw">>}), {ok, St}
    end;
dispatch(_, R, St) -> rep(St, R, false, #{err => <<"op">>}), {ok, St}.

%% ---------------- linked devices ----------------
dev_msg(Uid, Did, Sp, Dh, Dt, Ts) ->
    <<"nx-dev|", Uid/binary, "|", Did/binary, "|", Sp/binary, "|", Dh/binary, "|",
      (integer_to_binary(Dt))/binary, "|", (integer_to_binary(Ts))/binary>>.

dev_req(R, #st{uid = Uid, tok = Tok}) ->
    chk(nortix_db:session_dev(Tok) =:= <<"pending">>, <<"session">>),
    chk(nortix_hub:allow(<<"dq|", Uid/binary>>, 10, 3600), <<"rate">>),
    Did = g(R, <<"did">>), Sp = g(R, <<"sp">>), Dh = g(R, <<"dh">>),
    Raw = case nortix_util:parse_sp(Sp) of {ok, X} -> X; error -> throw({err, <<"id">>}) end,
    chk(nortix_util:id_of_sp(Raw) =:= Did, <<"id">>),
    chk(byte_size(Dh) > 0 andalso byte_size(Dh) =< 200, <<"bad">>),
    chk(nortix_db:user_by_id(Did) =:= none andalso nortix_db:device_by_id(Did) =:= none, <<"idtaken">>),
    chk(length(nortix_db:devices_of(Uid)) < ?MAXDEV, <<"limit">>),
    Name = nortix_util:cut(g(R, <<"name">>), 80),
    nortix_hub:devreq_put(Uid, Did, #{did => Did, sp => Sp, dh => Dh, dt => gi(R, <<"dt">>), name => Name}),
    [P ! {push, #{op => dev_req, did => Did, name => Name}} || P <- nortix_hub:online_pids(Uid)],
    ok.

dev_pending(#st{uid = Uid, tok = Tok}) ->
    chk(nortix_db:session_dev(Tok) =:= undefined, <<"session">>),
    #{pending => [maps:remove(exp, M) || M <- nortix_hub:devreq_list(Uid)]}.

dev_add(R, #st{uid = Uid, tok = Tok}) ->
    chk(nortix_db:session_dev(Tok) =:= undefined, <<"session">>),
    Did = g(R, <<"did">>), Ts = gi(R, <<"ts">>), Sig = g(R, <<"sig">>),
    U = case nortix_db:user_by_id(Uid) of none -> throw({err, <<"nouser">>}); X -> X end,
    M = case nortix_hub:devreq_get(Uid, Did) of {ok, Q} -> Q; none -> throw({err, <<"expired">>}) end,
    chk(abs(erlang:system_time(millisecond) - Ts) =< 600000, <<"sig">>),
    #{sp := Sp, dh := Dh, dt := Dt, name := Name} = M,
    chk(nortix_util:verify_sig(U#user.sp, dev_msg(Uid, Did, Sp, Dh, Dt, Ts), Sig), <<"sig">>),
    chk(length(nortix_db:devices_of(Uid)) < ?MAXDEV, <<"limit">>),
    ok = nortix_db:add_device(#device{id = Did, uid = Uid, sp = Sp, dh = Dh, dt = Dt, name = Name, cert = Sig, ts = Ts}),
    nortix_hub:devreq_del(Uid, Did),
    logger:notice("device ~s linked to ~s", [Did, Uid]),
    [P ! {push, #{op => dev_added, did => Did}} || P <- nortix_hub:online_pids(Uid)],
    ok.

dev_status(R, #st{uid = Uid}) ->
    Did = g(R, <<"did">>),
    case nortix_db:device_by_id(Did) of
        #device{uid = Uid} = D ->
            Asp = case nortix_db:user_by_id(Uid) of none -> <<>>; AU -> AU#user.sp end,
            Nm = case nortix_db:user_by_id(Uid) of none -> <<>>; AU2 -> AU2#user.name end,
            #{state => <<"added">>, cert => D#device.cert, ts => D#device.ts, asp => Asp, name => Nm};
        _ ->
            case nortix_hub:devreq_get(Uid, Did) of
                {ok, _} -> #{state => <<"pending">>};
                none -> #{state => <<"none">>}
            end
    end.

dev_list(R, #st{uid = Me}) ->
    chk(nortix_hub:allow(<<"dl|", Me/binary>>, 600, 3600), <<"rate">>),
    Acc = g(R, <<"uid">>),
    chk(nortix_util:is_hex(Acc, 24), <<"bad">>),
    #{devices => [#{id => D#device.id, sp => D#device.sp, dh => D#device.dh, dt => D#device.dt,
                    n => D#device.name, cert => D#device.cert, ts => D#device.ts}
                  || D <- nortix_db:devices_of(Acc)]}.

dev_del(R, #st{uid = Uid, tok = Tok}) ->
    Did = g(R, <<"did">>),
    Mine = nortix_db:session_dev(Tok),
    chk(Mine =:= undefined orelse Mine =:= Did, <<"session">>),
    case nortix_db:device_by_id(Did) of
        #device{uid = Uid} ->
            [P ! kick || P <- nortix_hub:online_pids(Did)],
            nortix_db:del_device(Did);
        _ -> throw({err, <<"device">>})
    end.

topic_ok(T) -> T =:= <<"people-v1">> orelse T =:= <<"pubdir-v1">>.

%% ---------------- registration / login ----------------
new_flow(Flow) ->
    Code = nortix_util:code6(),
    case nortix_mail:send(maps:get(email, Flow), Code) of
        ok -> nortix_hub:flow_new(Flow#{code => Code});
        {error, E} -> logger:error("mail error: ~p", [E]), throw({err, <<"mail">>})
    end.

ip_ok(Pfx, Ip, N) ->
    Mult = case nortix_cfg:get(<<"ip_limit_mult">>, 1) of M when is_integer(M), M >= 1 -> M; _ -> 1 end,
    nortix_hub:allow(<<Pfx/binary, Ip/binary>>, N * Mult, 3600).

mail_ok(Email) ->
    Max = case nortix_cfg:get(<<"mail_limit">>, 5) of M when is_integer(M), M >= 1 -> M; _ -> 5 end,
    nortix_hub:allow(<<"m|", Email/binary>>, Max, 3600).

email_of(R) ->
    Email = nortix_util:lower(nortix_util:trim(g(R, <<"email">>))),
    chk(nortix_util:valid_email(Email), <<"email">>),
    Email.

reg1(R, #st{ip = Ip}) ->
    chk(ip_ok(<<"a|">>, Ip, 12), <<"rate">>),
    nortix_geo:warm_async(Ip),
    Email = email_of(R),
    chk(mail_ok(Email), <<"rate">>),
    PH = nortix_util:email_hash(Email),
    chk(nortix_db:user_by_phone(PH) =:= none, <<"exists">>),
    Pwk = g(R, <<"pwk">>), Dh = g(R, <<"dh">>), Id = g(R, <<"id">>), Sp = g(R, <<"sp">>),
    chk(byte_size(Pwk) >= 20 andalso byte_size(Pwk) =< 120 andalso byte_size(Dh) > 0 andalso byte_size(Dh) =< 200, <<"bad">>),
    Raw = case nortix_util:parse_sp(Sp) of {ok, X} -> X; error -> throw({err, <<"id">>}) end,
    chk(nortix_util:id_of_sp(Raw) =:= Id, <<"id">>),
    Ts = gi(R, <<"ts">>),
    chk(abs(erlang:system_time(millisecond) - Ts) =< 600000 andalso
        nortix_util:verify_sig(Sp, <<"nx-reg|", Id/binary, "|", (integer_to_binary(Ts))/binary>>, g(R, <<"sig">>)), <<"sig">>),
    chk(nortix_db:user_by_id(Id) =:= none, <<"idtaken">>),
    Salt = crypto:strong_rand_bytes(16),
    FlowId = new_flow(#{kind => reg, email => Email, phone_hash => PH, salt => Salt,
                        pw_hash => nortix_util:hash_pw(Pwk, Salt), id => Id, sp => Sp, dh => Dh, dt => gi(R, <<"dt">>),
                        name => nortix_util:cut(g(R, <<"name">>), 80), dev => nortix_util:cut(g(R, <<"device">>), 80)}),
    #{flow => FlowId, hint => nortix_util:mask_email(Email)}.

reg2(R, #st{ip = Ip}) ->
    chk(ip_ok(<<"b|">>, Ip, 30), <<"rate">>),
    case nortix_hub:flow_check(g(R, <<"flow">>), reg, nortix_util:trim(g(R, <<"code">>))) of
        {error, E} -> throw({err, E});
        {ok, F} ->
            U = #user{id = maps:get(id, F), phone_hash = maps:get(phone_hash, F), email = maps:get(email, F),
                      pw_hash = maps:get(pw_hash, F), salt = maps:get(salt, F), sp = maps:get(sp, F),
                      dh = maps:get(dh, F), dt = maps:get(dt, F), name = maps:get(name, F)},
            case nortix_db:create_user(U) of
                ok -> ok;
                {error, _} -> throw({err, <<"exists">>})
            end,
            {City, Co} = nortix_geo:lookup(Ip),
            Tok = nortix_db:new_session_ex(U#user.id, maps:get(dev, F),
                                           #{kind => <<"app">>, ip => Ip, city => City, country => Co}),
            logger:notice("registered ~s", [U#user.id]),
            #{token => Tok, id => U#user.id}
    end.

log1(R, #st{ip = Ip}) ->
    chk(ip_ok(<<"a|">>, Ip, 12), <<"rate">>),
    nortix_geo:warm_async(Ip),
    Email = email_of(R),
    U = case nortix_db:user_by_phone(nortix_util:email_hash(Email)) of none -> throw({err, <<"nouser">>}); X -> X end,
    chk(mail_ok(Email), <<"rate">>),
    Now = nortix_util:now_s(),
    chk(U#user.lock_until =< Now, <<"locked">>),
    case nortix_util:eq(nortix_util:hash_pw(g(R, <<"pwk">>), U#user.salt), U#user.pw_hash) of
        true -> nortix_db:set_fails(U#user.id, 0, 0);
        false ->
            Fails = U#user.fails + 1,
            case Fails >= 8 of
                true -> nortix_db:set_fails(U#user.id, 0, Now + 900);
                false -> nortix_db:set_fails(U#user.id, Fails, 0)
            end,
            throw({err, <<"pw">>})
    end,
    FlowId = new_flow(#{kind => log, uid => U#user.id, email => U#user.email, dev => nortix_util:cut(g(R, <<"device">>), 80)}),
    #{flow => FlowId, hint => nortix_util:mask_email(U#user.email)}.

log2(R, #st{ip = Ip}) ->
    chk(ip_ok(<<"b|">>, Ip, 30), <<"rate">>),
    case nortix_hub:flow_check(g(R, <<"flow">>), log, nortix_util:trim(g(R, <<"code">>))) of
        {error, E} -> throw({err, E});
        {ok, F} ->
            Uid = maps:get(uid, F),
            Have = g(R, <<"have">>),
            Link = maps:get(<<"link">>, R, false) =:= true,
            Dev = maps:get(dev, F),
            U = case nortix_db:user_by_id(Uid) of none -> throw({err, <<"nouser">>}); X -> X end,
            {City, Co} = nortix_geo:lookup(Ip),
            Kind = case Link of true -> <<"dev">>; false -> <<"app">> end,
            Tok = nortix_db:new_session_ex(Uid, Dev, #{kind => Kind, ip => Ip, city => City, country => Co}),
            case Link of true -> ok = nortix_db:bind_session(Tok, <<"pending">>); false -> ok end,
            Alert = nortix_db:alert_add(Uid, Dev, City, Co, nortix_geo:mask_ip(Ip), Tok),
            nortix_hub:push_user(Uid, #{op => login_alert, alert => Alert}),
            Base = #{token => Tok, id => Uid, name => U#user.name},
            case Have =:= Uid andalso not Link of
                true -> nortix_db:del_other_sessions(Uid, Tok), nortix_hub:kick_all(Uid, undefined), Base;
                false -> Base
            end
    end.

%% ---------------- auth ----------------
auth(R, #st{ip = Ip, sock = S} = St) ->
    case nortix_hub:allow(<<"c|", Ip/binary>>, 40, 600) of
        false -> rep(St, R, false, #{err => <<"rate">>}), {ok, St};
        true ->
            Tok = g(R, <<"token">>),
            case nortix_db:session_info(Tok) of
                none -> rep(St, R, false, #{err => <<"session">>}), {ok, St};
                {ok, Sess, _Meta} ->
                    Uid = Sess#session.uid,
                    try mailbox(Uid, Tok, R) of
                        MB ->
                            put(mb, MB),
                            put(th, Sess#session.tok),
                            nortix_hub:tok_add(Sess#session.tok, self()),
                            case MB of undefined -> ok; _ -> nortix_hub:online_add(MB, self()) end,
                            ssl:setopts(S, [{packet_size, ?MAXF}]),
                            Master = (nortix_db:session_dev(Tok) =:= undefined),
                            St2 = St#st{uid = Uid, mb = MB, tok = Tok, master = Master},
                            rep(St2, R, true, #{
                                id => Uid,
                                mb => case MB of undefined -> <<>>; _ -> MB end,
                                sess_id => nortix_db:sess_id_of(Tok),
                                alerts => nortix_db:alerts_unacked(Uid)
                            }),
                            case MB of undefined -> ok; _ -> self() ! flush end,
                            {ok, St2}
                    catch
                        throw:{err, C} -> rep(St, R, false, #{err => C}), {ok, St}
                    end
            end
    end.

mailbox(Uid, Tok, R) ->
    Did = g(R, <<"did">>),
    case nortix_db:session_dev(Tok) of
        undefined when Did =:= <<>> -> Uid;
        undefined -> throw({err, <<"session">>});
        <<"pending">> when Did =:= <<>> -> undefined;
        <<"pending">> -> devauth(Uid, Tok, Did, R);
        Bound when Did =:= <<>>; Did =:= Bound -> Bound;
        _ -> throw({err, <<"session">>})
    end.

devauth(Uid, Tok, Did, R) ->
    case nortix_db:device_by_id(Did) of
        #device{uid = Uid, sp = Sp} ->
            Ts = gi(R, <<"ts">>),
            chk(abs(erlang:system_time(millisecond) - Ts) =< 600000 andalso
                nortix_util:verify_sig(Sp, <<"nx-devauth|", Did/binary, "|", (integer_to_binary(Ts))/binary>>, g(R, <<"sig">>)), <<"sig">>),
            ok = nortix_db:bind_session(Tok, Did),
            Did;
        _ -> throw({err, <<"device">>})
    end.

flush(St, Uid, After) ->
    case nortix_db:pending(Uid, After, 200) of
        [] -> ok;
        L ->
            [send(St, #{op => msg, seq => Sq, wire => W}) || {Sq, W} <- L],
            {Last, _} = lists:last(L),
            flush(St, Uid, Last)
    end.

%% ---------------- messages ----------------
send_op(R, #st{sendn = N0, sendt = T0} = St) ->
    Now = nortix_util:now_s(),
    {N, T} = case Now =:= T0 of true -> {N0 + 1, T0}; false -> {1, Now} end,
    St2 = St#st{sendn = N, sendt = T},
    To = g(R, <<"to">>), Wire = g(R, <<"wire">>),
    guarded(St2, R, fun() ->
        chk(N =< 60, <<"rate">>),
        chk(nortix_util:is_hex(To, 24) andalso Wire =/= <<>> andalso byte_size(Wire) =< ?MAXWIRE, <<"bad">>),
        Known = nortix_db:user_by_id(To) =/= none orelse nortix_db:device_by_id(To) =/= none,
        case Known of
            false -> ok;
            true ->
                Seq = nortix_db:enqueue(To, Wire),
                [P ! {push, #{op => msg, seq => Seq, wire => Wire}} || P <- nortix_hub:online_pids(To)],
                ok
        end end).
