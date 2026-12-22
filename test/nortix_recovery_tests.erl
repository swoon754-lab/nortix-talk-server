-module(nortix_recovery_tests).
-include_lib("eunit/include/eunit.hrl").
-include("nortix.hrl").

recovery_test_() ->
    {setup, fun setup/0, fun cleanup/1,
     fun(_) ->
         [fun recovery_db_roundtrip/0,
          fun signature_checks/0,
          fun flow_single_use/0,
          fun sec_backup_codes/0]
     end}.

setup() ->
    Dir = filename:join("/tmp", "nortix_eunit_" ++ integer_to_list(erlang:unique_integer([positive]))),
    Key = crypto:strong_rand_bytes(32),
    persistent_term:put(nortix_cfg, #{
        <<"data_dir">> => list_to_binary(Dir),
        <<"email_key">> => base64:encode(Key),
        <<"smtp_host">> => <<>>,
        <<"log_codes">> => false,
        <<"mail_limit">> => 100,
        <<"ip_limit_mult">> => 100
    }),
    catch mnesia:stop(),
    application:set_env(mnesia, dir, Dir),
    catch mnesia:delete_schema([node()]),
    ok = nortix_db:init(),
    {ok, Hub} = nortix_hub:start_link(),
    unlink(Hub),
    {Dir, Hub}.

cleanup({Dir, Hub}) ->
    catch gen_server:stop(Hub),
    catch mnesia:stop(),
    catch file:del_dir_r(Dir),
    persistent_term:erase(nortix_cfg),
    ok.

recovery_db_roundtrip() ->
    {K, Pub} = keypair(),
    Id = nortix_util:id_of_sp(Pub),
    Email = <<"user@example.com">>,
    U = #user{id = Id, phone_hash = nortix_util:email_hash(Email), email = Email,
              pw_hash = <<>>, salt = <<>>, sp = b64u(Pub), dh = <<"dh">>},
    ok = nortix_db:create_user(U),
    Lookup = nortix_util:rand_hex(32),
    Hash = nortix_util:recovery_lookup_hash(Lookup),
    Blob = <<"opaque-export">>,
    ?assertEqual(ok, nortix_db:put_recovery(Id, Hash, Blob, 1)),
    #recovery{account_id = Id, version = 1, blob = Blob} = nortix_db:recovery_by_lookup(Hash),
    ?assertMatch(#recovery{version = 1}, nortix_db:recovery_by_account(Id)),
    ?assertEqual({error, version}, nortix_db:put_recovery(Id, Hash, <<"v2">>, 1)),
    ?assertEqual(ok, nortix_db:put_recovery(Id, Hash, <<"v2">>, 2)),
    ?assertMatch(#recovery{version = 2, blob = <<"v2">>}, nortix_db:recovery_by_account(Id)),

    {K2, Pub2} = keypair(),
    Id2 = nortix_util:id_of_sp(Pub2),
    Email2 = <<"other@example.com">>,
    U2 = #user{id = Id2, phone_hash = nortix_util:email_hash(Email2), email = Email2,
               pw_hash = <<>>, salt = <<>>, sp = b64u(Pub2), dh = <<"dh2">>},
    ok = nortix_db:create_user(U2),
    ?assertEqual({error, lookup}, nortix_db:put_recovery(Id2, Hash, <<"x">>, 1)),

    Hash2 = nortix_util:recovery_lookup_hash(nortix_util:rand_hex(32)),
    {ok, Codes2} = nortix_db:put_recovery_sec(Id2, Hash2, <<"blob2">>, 1, Email2),
    ?assertEqual(8, length(Codes2)),
    ?assertEqual({ok, []}, nortix_db:put_recovery_sec(Id2, Hash2, <<"blob3">>, 2, Email2)),
    ?assertMatch(#recovery{version = 2, blob = <<"blob3">>}, nortix_db:recovery_by_account(Id2)),

    {new, Codes} = nortix_db:ensure_acct_sec(Id, Email),
    ?assertEqual(8, length(Codes)),
    S = nortix_db:acct_sec(Id),
    ?assertNotEqual(Email, S#acct_sec.email_ct),
    ?assertEqual({ok, Email}, nortix_sec:decrypt_email(S#acct_sec.email_ct)),
    ?assertEqual({existing, []}, nortix_db:ensure_acct_sec(Id, Email)),
    [Code | _] = Codes,
    ?assertEqual(true, nortix_db:consume_backup(Id, Code)),
    ?assertEqual(false, nortix_db:consume_backup(Id, Code)),

    ok = nortix_db:delete_recovery(Id),
    ?assertEqual(none, nortix_db:recovery_by_account(Id)),
    ?assertEqual(none, nortix_db:recovery_by_lookup(Hash)),
    ok = nortix_db:delete_user(Id),
    ?assertEqual(none, nortix_db:user_by_id(Id)),
    ?assertEqual(<<>>, (nortix_db:acct_sec(Id))#acct_sec.email_ct),
    _ = K, _ = K2,
    ok.

signature_checks() ->
    {K, Pub} = keypair(),
    Sp = b64u(Pub),
    Lookup = nortix_util:rand_hex(32),
    Blob = <<"encrypted-account-export">>,
    Msg = nortix_util:rec_put_msg(<<"0123456789abcdef01234567">>, 1, Lookup,
                                  nortix_util:sha256_hex(Blob), 1760000000000),
    Sig = b64u(public_key:sign(Msg, sha256, K)),
    ?assert(nortix_util:verify_sig(Sp, Msg, Sig)),
    ?assertNot(nortix_util:verify_sig(Sp, <<"tampered">>, Sig)),
    Nonce = nortix_util:rand_hex(32),
    Uid = <<"0123456789abcdef01234567">>,
    M1 = nortix_util:rec_finish_msg(Uid, Nonce),
    M2 = nortix_util:rec_del_msg(Uid, Nonce),
    ?assertNotEqual(M1, M2),
    ?assert(nortix_util:verify_sig(Sp, M1, b64u(public_key:sign(M1, sha256, K)))),
    ?assert(nortix_util:verify_sig(Sp, M2, b64u(public_key:sign(M2, sha256, K)))),
    ?assertEqual(nortix_util:recovery_lookup_hash(Lookup),
                 nortix_util:recovery_lookup_hash(Lookup)),
    ?assertNotEqual(nortix_util:recovery_lookup_hash(Lookup),
                    nortix_util:recovery_lookup_hash(<<"other">>)).

flow_single_use() ->
    Uid = <<"0123456789abcdef01234567">>,
    Nonce = nortix_util:rand_hex(32),
    F = #{kind => rec, uid => Uid, nonce => Nonce, purpose => <<"login">>, code => <<"123456">>},
    Flow = nortix_hub:flow_new(F),
    {ok, Peeked} = nortix_hub:flow_peek(Flow, rec),
    ?assertEqual(Nonce, maps:get(nonce, Peeked)),
    ?assertEqual({error, <<"code">>}, nortix_hub:flow_check(Flow, rec, <<"000000">>)),
    ?assertMatch({ok, _}, nortix_hub:flow_peek(Flow, rec)),
    ?assertMatch({ok, _}, nortix_hub:flow_check(Flow, rec, <<"123456">>)),
    ?assertEqual({error, <<"expired">>}, nortix_hub:flow_check(Flow, rec, <<"123456">>)),
    ?assertEqual({error, <<"expired">>}, nortix_hub:flow_peek(Flow, rec)),
    ok.

sec_backup_codes() ->
    {Codes, Hashes} = nortix_sec:new_backup_codes(),
    ?assertEqual(8, length(Codes)),
    ?assertEqual(8, length(Hashes)),
    [C | _] = Codes,
    ?assertEqual({true, tl(Hashes)}, nortix_sec:verify_backup(string:uppercase(C), Hashes)),
    ?assertEqual(false, nortix_sec:verify_backup(C, tl(Hashes))),
    ?assertNotEqual(C, nortix_sec:hash_backup(C)),
    ok.

keypair() ->
    K = public_key:generate_key({namedCurve, secp256r1}),
    {K, element(5, K)}.

b64u(B) ->
    S = base64:encode(B),
    S1 = binary:replace(binary:replace(S, <<"+">>, <<"-">>, [global]), <<"/">>, <<"_">>, [global]),
    binary:replace(S1, <<"=">>, <<>>, [global]).
