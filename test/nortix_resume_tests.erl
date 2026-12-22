%% Unfinished phrase registration (resume) and one-time backup codes (regen).
-module(nortix_resume_tests).
-include_lib("eunit/include/eunit.hrl").
-include("nortix.hrl").

resume_test_() ->
    {setup, fun setup/0, fun cleanup/1,
     [fun resume_after_reg2_until_recovery_exists/0,
      fun resume_refused_cases/0,
      fun resumed_account_can_put_recovery/0,
      fun resume_flow_dies_when_recovery_appears/0,
      fun regen_codes_replaces_the_old_set/0,
      fun lost_answer_scenario/0,
      fun password_login_turns_off_after_recovery/0,
      fun twofa_off_after_grace/0]}.

setup() ->
    Dir = filename:join("/tmp", "nortix_resume_" ++ integer_to_list(erlang:unique_integer([positive]))),
    persistent_term:put(nortix_cfg, #{<<"data_dir">> => list_to_binary(Dir), <<"email_key">> => base64:encode(crypto:strong_rand_bytes(32)),
                                      <<"smtp_host">> => <<>>, <<"log_codes">> => true, <<"mail_limit">> => 1000, <<"ip_limit_mult">> => 1000}),
    catch mnesia:stop(),
    application:set_env(mnesia, dir, Dir),
    catch mnesia:delete_schema([node()]),
    ok = nortix_db:init(),
    {ok, Hub} = nortix_hub:start_link(),
    unlink(Hub),
    {Dir, Hub}.

cleanup({Dir, Hub}) ->
    catch gen_server:stop(Hub), catch mnesia:stop(), catch file:del_dir_r(Dir), persistent_term:erase(nortix_cfg), ok.

%% ---- helpers ----
st() -> {st, undefined, <<"10.1.1.1">>, undefined, undefined, undefined, false, 0, 0}.
keypair() -> K = public_key:generate_key({namedCurve, secp256r1}), {K, element(5, K)}.
b64u(B) -> binary:replace(binary:replace(string:trim(base64:encode(B), trailing, "="), <<"+">>, <<"-">>, [global]), <<"/">>, <<"_">>, [global]).
sign(K, Msg) -> b64u(public_key:sign(Msg, sha256, K)).
flow_code(Flow) -> [{_, #{code := C}}] = ets:lookup(nortix_flows, Flow), C.
err(Fun) -> try Fun(), ok catch throw:{err, E} -> E end.

reg1_req(K, Pub, Email, Extra) ->
    Id = nortix_util:id_of_sp(Pub), Sp = b64u(Pub), Ts = erlang:system_time(millisecond),
    Extra#{<<"email">> => Email, <<"id">> => Id, <<"sp">> => Sp, <<"dh">> => <<"dhpub">>, <<"dt">> => 1, <<"name">> => <<"Anna">>,
           <<"device">> => <<"Pixel">>, <<"ts">> => Ts,
           <<"sig">> => sign(K, <<"nx-reg|", Id/binary, "|", (integer_to_binary(Ts))/binary>>)}.
register_account(K, Pub, Email) ->
    #{flow := Fl} = nortix_conn:reg1(reg1_req(K, Pub, Email, #{}), st()),
    #{token := Tok, id := Id} = nortix_conn:reg2(#{<<"flow">> => Fl, <<"code">> => flow_code(Fl)}, st()),
    {Tok, Id}.
put_req(K, Id, Version, Extra) ->
    Lookup = maps:get(lookup, Extra, nortix_util:rand_hex(32)),
    Blob = crypto:strong_rand_bytes(64), Ts = erlang:system_time(millisecond),
    Msg = nortix_util:rec_put_msg(Id, Version, Lookup, nortix_util:sha256_hex(Blob), Ts),
    Base = #{<<"lookup">> => Lookup, <<"blob">> => base64:encode(Blob), <<"version">> => Version, <<"ts">> => Ts, <<"sig">> => sign(K, Msg)},
    maps:merge(Base, maps:remove(lookup, Extra)).

%% ---- tests ----
resume_after_reg2_until_recovery_exists() ->
    {K, Pub} = keypair(), Email = <<"anna@example.com">>,
    {Tok1, Id} = register_account(K, Pub, Email),
    ?assertEqual(none, nortix_db:recovery_by_account(Id)),
    %% the phone was killed before rec_put: the same key registers again with the same address
    #{flow := Fl2} = nortix_conn:reg1(reg1_req(K, Pub, Email, #{}), st()),
    #{token := Tok2, id := Id, resumed := true} = nortix_conn:reg2(#{<<"flow">> => Fl2, <<"code">> => flow_code(Fl2)}, st()),
    ?assertNotEqual(Tok1, Tok2),
    ?assertMatch({ok, _, _}, nortix_db:session_info(Tok2)),
    ?assertEqual(1, length(mnesia:dirty_match_object(#user{id = Id, _ = '_'}))),    %% no second account
    %% and again: resuming can be repeated until the recovery record exists
    #{flow := Fl3} = nortix_conn:reg1(reg1_req(K, Pub, Email, #{}), st()),
    ?assertMatch(#{resumed := true}, nortix_conn:reg2(#{<<"flow">> => Fl3, <<"code">> => flow_code(Fl3)}, st())),
    %% resume still needs the mailbox: a wrong code does not open anything
    #{flow := Fl4} = nortix_conn:reg1(reg1_req(K, Pub, Email, #{}), st()),
    ?assertEqual(<<"code">>, err(fun() -> nortix_conn:reg2(#{<<"flow">> => Fl4, <<"code">> => <<"000000">>}, st()) end)).

resume_refused_cases() ->
    {K, Pub} = keypair(), Email = <<"bob@example.com">>,
    {_, Id} = register_account(K, Pub, Email),
    %% another key, same address: refused (identity key mismatch)
    {K2, Pub2} = keypair(),
    ?assertEqual(<<"exists">>, err(fun() -> nortix_conn:reg1(reg1_req(K2, Pub2, Email, #{}), st()) end)),
    %% same key but the signature is not by that key
    Bad = (reg1_req(K, Pub, Email, #{}))#{<<"sig">> => sign(K2, <<"nx-reg|", Id/binary, "|1">>)},
    ?assertEqual(<<"sig">>, err(fun() -> nortix_conn:reg1(Bad, st()) end)),
    %% a client that sends a password (old protocol) can never resume
    ?assertEqual(<<"exists">>, err(fun() -> nortix_conn:reg1(reg1_req(K, Pub, Email, #{<<"pwk">> => <<"0123456789012345678901234567890">>}), st()) end)),
    %% an account WITH a password is never resumable
    {K3, Pub3} = keypair(), Email3 = <<"carl@example.com">>, Id3 = nortix_util:id_of_sp(Pub3),
    ok = nortix_db:create_user(#user{id = Id3, phone_hash = nortix_util:email_hash(Email3), email = Email3, pw_hash = <<"h">>, salt = <<"s">>, sp = b64u(Pub3), dh = <<"d">>}),
    ?assertEqual(<<"exists">>, err(fun() -> nortix_conn:reg1(reg1_req(K3, Pub3, Email3, #{}), st()) end)),
    %% same key under another address: the key is already taken
    ?assertEqual(<<"idtaken">>, err(fun() -> nortix_conn:reg1(reg1_req(K, Pub, <<"other@example.com">>, #{}), st()) end)).

resumed_account_can_put_recovery() ->
    {K, Pub} = keypair(), Email = <<"dina@example.com">>,
    {_, Id} = register_account(K, Pub, Email),
    #{flow := Fl} = nortix_conn:reg1(reg1_req(K, Pub, Email, #{}), st()),
    #{id := Id} = nortix_conn:reg2(#{<<"flow">> => Fl, <<"code">> => flow_code(Fl)}, st()),
    #{backup_codes := Codes} = nortix_conn:rec_put(put_req(K, Id, 1, #{}), Id),
    ?assertEqual(8, length(Codes)),
    ?assertMatch(#recovery{version = 1}, nortix_db:recovery_by_account(Id)),
    %% once the record exists the half-registration path is closed
    ?assertEqual(<<"exists">>, err(fun() -> nortix_conn:reg1(reg1_req(K, Pub, Email, #{}), st()) end)),
    ok.

resume_flow_dies_when_recovery_appears() ->
    %% the resume flow was started, then the first phone finished rec_put: the old flow must not mint a new session
    {K, Pub} = keypair(), Email = <<"gus@example.com">>,
    {_, Id} = register_account(K, Pub, Email),
    #{flow := Fl} = nortix_conn:reg1(reg1_req(K, Pub, Email, #{}), st()),
    #{backup_codes := _} = nortix_conn:rec_put(put_req(K, Id, 1, #{}), Id),
    ?assertEqual(<<"exists">>, err(fun() -> nortix_conn:reg2(#{<<"flow">> => Fl, <<"code">> => flow_code(Fl)}, st()) end)).

regen_codes_replaces_the_old_set() ->
    {K, Pub} = keypair(), {_, Id} = register_account(K, Pub, <<"eva@example.com">>),
    L = nortix_util:rand_hex(32),
    #{backup_codes := First} = nortix_conn:rec_put(put_req(K, Id, 1, #{lookup => L}), Id),
    ?assertEqual(ok, nortix_conn:rec_put(put_req(K, Id, 2, #{lookup => L}), Id)),              %% plain update: no codes
    ?assertMatch(#{backup_codes := _}, nortix_conn:rec_put(put_req(K, Id, 3, #{lookup => L, <<"regen_codes">> => true}), Id)),
    #{backup_codes := Second} = nortix_conn:rec_put(put_req(K, Id, 4, #{lookup => L, <<"regen_codes">> => true}), Id),
    ?assertEqual(8, length(Second)),
    ?assertNotEqual(lists:sort(First), lists:sort(Second)),
    ?assertEqual(false, nortix_db:consume_backup(Id, hd(First))),                              %% the old set is dead
    ?assertEqual(true, nortix_db:consume_backup(Id, hd(Second))),
    ?assertEqual(false, nortix_db:consume_backup(Id, hd(Second))),
    %% regen is not an unsigned shortcut: without a valid signature nothing changes
    BadReq = (put_req(K, Id, 5, #{lookup => L, <<"regen_codes">> => true}))#{<<"sig">> => <<"AAAA">>},
    ?assertEqual(<<"sig">>, err(fun() -> nortix_conn:rec_put(BadReq, Id) end)),
    ?assertEqual(true, nortix_db:consume_backup(Id, lists:nth(2, Second))),
    %% a version that does not grow is still refused with regen
    ?assertEqual(<<"version">>, err(fun() -> nortix_conn:rec_put(put_req(K, Id, 4, #{lookup => L, <<"regen_codes">> => true}), Id) end)).

lost_answer_scenario() ->
    %% put #1 reached the server but the answer (with the codes) was lost; the retry asks for new codes
    {K, Pub} = keypair(), {_, Id} = register_account(K, Pub, <<"fay@example.com">>),
    L = nortix_util:rand_hex(32),
    #{backup_codes := Lost} = nortix_conn:rec_put(put_req(K, Id, 1, #{lookup => L}), Id),
    ?assertEqual(ok, nortix_conn:rec_put(put_req(K, Id, 2, #{lookup => L}), Id)),              %% naive retry: no codes at all
    #{backup_codes := Fresh} = nortix_conn:rec_put(put_req(K, Id, 3, #{lookup => L, <<"regen_codes">> => true}), Id),
    ?assertEqual(8, length(Fresh)),
    ?assertEqual(false, nortix_db:consume_backup(Id, hd(Lost))),
    ?assertEqual(true, nortix_db:consume_backup(Id, hd(Fresh))).
password_login_turns_off_after_recovery() ->
    {K, Pub} = keypair(), Email = <<"legacy@example.com">>, Id = nortix_util:id_of_sp(Pub),
    Pwk = <<"01234567890123456789012345678901">>, Salt = crypto:strong_rand_bytes(16),
    ok = nortix_db:create_user(#user{id = Id, phone_hash = nortix_util:email_hash(Email), email = Email,
                                     pw_hash = nortix_util:hash_pw(Pwk, Salt), salt = Salt, sp = b64u(Pub), dh = <<"dh">>, name = <<"Old">>}),
    #{flow := Fl} = nortix_conn:log1(#{<<"email">> => Email, <<"pwk">> => Pwk, <<"device">> => <<"Pixel">>}, st()),
    %% before the phrase record exists the password flow works
    #{flow := FlCheck} = nortix_conn:log1(#{<<"email">> => Email, <<"pwk">> => Pwk, <<"device">> => <<"Pixel">>}, st()),
    ?assert(is_binary(FlCheck)),
    %% a flow opened before migration may finish, and reports that the account now has a recovery record
    #{backup_codes := _} = nortix_conn:rec_put(put_req(K, Id, 1, #{}), Id),
    ?assertMatch(#{has_rec := true}, nortix_conn:log2(#{<<"flow">> => Fl, <<"code">> => flow_code(Fl), <<"device">> => <<"Pixel">>}, st())),
    %% after migration the password is no longer accepted for sign-in
    ?assertEqual(<<"phrase">>, err(fun() -> nortix_conn:log1(#{<<"email">> => Email, <<"pwk">> => Pwk, <<"device">> => <<"Pixel">>}, st()) end)).

twofa_off_after_grace() ->
    {K, Pub} = keypair(), Email = <<"grace@example.com">>, L = nortix_util:rand_hex(32),
    {_, Id} = register_account(K, Pub, Email),
    #{backup_codes := _} = nortix_conn:rec_put(put_req(K, Id, 1, #{lookup => L}), Id),
    ?assertEqual(true, nortix_db:twofa_enabled(Id)),
    %% the timer is not immediate: before the deadline everything stays on
    nortix_db:set_twofa_off(Id, nortix_util:now_s() + 100),
    ?assertMatch({pending, _}, nortix_db:apply_twofa_off(Id)),
    ?assertEqual(true, nortix_db:twofa_enabled(Id)),
    %% after the deadline the next check flips 2FA off and removes the timer
    nortix_db:set_twofa_off(Id, nortix_util:now_s() - 1),
    ?assertEqual(applied, nortix_db:apply_twofa_off(Id)),
    ?assertEqual(false, nortix_db:twofa_enabled(Id)),
    ?assertEqual(none, nortix_db:apply_twofa_off(Id)),
    ?assertEqual(none, nortix_db:twofa_off_state(Id)),
    %% phrase login now opens a flow without an e-mail code
    #{flow := Fl, twofa := false} = nortix_conn:rec_begin(#{<<"lookup">> => L, <<"purpose">> => <<"login">>}, st()),
    ?assertMatch(#{uid := Id}, element(2, nortix_hub:flow_peek(Fl, rec))),
    %% cancel also clears a pending timer
    nortix_db:set_twofa_off(Id, nortix_util:now_s() + 100),
    ?assertMatch({pending, _}, nortix_db:twofa_off_state(Id)),
    ok = nortix_db:cancel_twofa_off(Id),
    ?assertEqual(none, nortix_db:twofa_off_state(Id)).
