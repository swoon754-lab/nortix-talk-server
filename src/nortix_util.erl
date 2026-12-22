-module(nortix_util).
-include_lib("public_key/include/public_key.hrl").
-export([rand_hex/1, sha256_hex/1, phone_hash/1, email_hash/1, recovery_lookup_hash/1,
         rec_put_msg/5, rec_finish_msg/2, rec_del_msg/2,
         hash_pw/2, eq/2, b64u/1, parse_sp/1,
         id_of_sp/1, verify_sig/3, code6/0, now_s/0, is_hex/2, valid_email/1, mask_email/1,
         lower/1, trim/1, cut/2]).

hex(Bin) -> << <<(hexd(N div 16)), (hexd(N rem 16))>> || <<N>> <= Bin >>.
hexd(N) when N < 10 -> $0 + N;
hexd(N) -> $a + N - 10.

rand_hex(N) -> hex(crypto:strong_rand_bytes(N)).
sha256_hex(B) -> hex(crypto:hash(sha256, B)).
phone_hash(Phone) -> sha256_hex(<<"nx-phone|", Phone/binary>>).
%% The account is identified by its e-mail address. The same SHA-256 is computed by the app (Auth.emailHash),
%% so people can find each other by e-mail without the server ever receiving a plain address list.
email_hash(Email) -> sha256_hex(<<"nx-email|", Email/binary>>).
%% The server only stores the hash of the phrase-derived lookup token.
recovery_lookup_hash(Lookup) -> sha256_hex(<<"nx-rec-lookup|", Lookup/binary>>).

rec_put_msg(Uid, Version, Lookup, BlobHash, Ts) ->
    <<"nx-rec-put|", Uid/binary, "|", (integer_to_binary(Version))/binary, "|",
      Lookup/binary, "|", BlobHash/binary, "|", (integer_to_binary(Ts))/binary>>.
rec_finish_msg(Uid, Nonce) -> <<"nx-rec|", Uid/binary, "|", Nonce/binary>>.
rec_del_msg(Uid, Nonce) -> <<"nx-rec-del|", Uid/binary, "|", Nonce/binary>>.

hash_pw(Pwk, Salt) -> crypto:pbkdf2_hmac(sha256, Pwk, Salt, 120000, 32).

eq(A, B) when is_binary(A), is_binary(B) ->
    byte_size(A) =:= byte_size(B) andalso crypto:hash_equals(A, B);
eq(_, _) -> false.

%% base64url without padding (as the app sends it) -> binary
b64u(B) when is_binary(B) ->
    S0 = binary:replace(binary:replace(B, <<"-">>, <<"+">>, [global]), <<"_">>, <<"/">>, [global]),
    S1 = binary:replace(S0, <<"=">>, <<>>, [global]),
    Pad = case byte_size(S1) rem 4 of 0 -> <<>>; 2 -> <<"==">>; 3 -> <<"=">>; _ -> throw(bad_b64) end,
    base64:decode(<<S1/binary, Pad/binary>>).

%% signing key of the app = 65-byte uncompressed P-256 point
parse_sp(Sp) ->
    try b64u(Sp) of
        <<4, _:32/binary, _:32/binary>> = Raw -> {ok, Raw};
        _ -> error
    catch _:_ -> error end.

%% id = hex(sha256(signPub))[:24]  (same as Crypto.idOf in the Android app)
id_of_sp(Raw) ->
    <<H:12/binary, _/binary>> = crypto:hash(sha256, Raw),
    hex(H).

%% Java "SHA256withECDSA" = DER signature over SHA-256(data)
verify_sig(Sp, Data, SigB64) ->
    try
        {ok, Raw} = parse_sp(Sp),
        Sig = b64u(SigB64),
        public_key:verify(Data, sha256, Sig, {#'ECPoint'{point = Raw}, {namedCurve, ?'secp256r1'}})
    catch _:_ -> false end.

code6() ->
    N = binary:decode_unsigned(crypto:strong_rand_bytes(4)) rem 1000000,
    iolist_to_binary(io_lib:format("~6..0B", [N])).

now_s() -> erlang:system_time(second).

is_hex(B, Len) when is_binary(B), byte_size(B) =:= Len ->
    re:run(B, "^[0-9a-f]+$", [{capture, none}]) =:= match;
is_hex(_, _) -> false.

valid_email(E) ->
    byte_size(E) >= 5 andalso byte_size(E) =< 120 andalso
    re:run(E, "^[^@\\s,;<>\"]+@[^@\\s,;<>\"]+\\.[^@\\s,;<>\"]{2,}\\z", [{capture, none}]) =:= match.

mask_email(E) ->
    case binary:split(E, <<"@">>) of
        [<<F, _/binary>>, D] -> <<F, "***@", D/binary>>;
        _ -> <<"***">>
    end.

lower(B) -> string:lowercase(B).
trim(B) -> string:trim(B).
cut(B, N) -> string:slice(B, 0, N).   %% N characters, never splits a UTF-8 sequence
