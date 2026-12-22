-module(nortix_sec).
-export([encrypt_email/1, decrypt_email/1, email_key/0,
         new_backup_codes/0, new_backup_codes/1, hash_backup/1, verify_backup/2,
         norm_backup/1]).

-define(EMAIL_AAD, <<"nx-email-v1">>).

email_key() ->
    case nortix_cfg:get(<<"email_key">>, undefined) of
        undefined -> erlang:error(no_email_key);
        <<>> -> erlang:error(no_email_key);
        B when is_binary(B) -> decode_key(B);
        L when is_list(L) -> decode_key(list_to_binary(L));
        _ -> erlang:error(bad_email_key)
    end.

decode_key(B) when byte_size(B) =:= 32 -> B;
decode_key(B) when byte_size(B) =:= 64 ->
    try binary:decode_hex(B) of
        K when byte_size(K) =:= 32 -> K;
        _ -> erlang:error(bad_email_key)
    catch _:_ -> erlang:error(bad_email_key) end;
decode_key(B) ->
    try base64:decode(B) of
        K when byte_size(K) =:= 32 -> K;
        _ -> erlang:error(bad_email_key)
    catch _:_ -> erlang:error(bad_email_key) end.

encrypt_email(Email) when is_binary(Email) ->
    Key = email_key(),
    IV = crypto:strong_rand_bytes(12),
    {Ct, Tag} = crypto:crypto_one_time_aead(aes_256_gcm, Key, IV, Email, ?EMAIL_AAD, 16, true),
    base64:encode(<<IV/binary, Tag/binary, Ct/binary>>).

decrypt_email(B64) when is_binary(B64) ->
    try
        <<IV:12/binary, Tag:16/binary, Ct/binary>> = base64:decode(B64),
        case crypto:crypto_one_time_aead(aes_256_gcm, email_key(), IV, Ct, ?EMAIL_AAD, Tag, false) of
            P when is_binary(P) -> {ok, P};
            _ -> {error, bad_email_cipher}
        end
    catch _:_ -> {error, bad_email_cipher} end;
decrypt_email(_) -> {error, bad_email_cipher}.

new_backup_codes() -> new_backup_codes(8).

new_backup_codes(N) when is_integer(N), N > 0 ->
    Codes = [nortix_util:rand_hex(5) || _ <- lists:seq(1, N)],
    {Codes, [hash_backup(C) || C <- Codes]}.

norm_backup(C) when is_binary(C) ->
    list_to_binary(string:uppercase(string:trim(binary_to_list(C))));
norm_backup(C) when is_list(C) ->
    list_to_binary(string:uppercase(string:trim(C))).

hash_backup(Code) ->
    nortix_util:sha256_hex(<<"nx-backup|", (norm_backup(Code))/binary>>).

verify_backup(Code, Hashes) when is_list(Hashes) ->
    H = hash_backup(Code),
    case lists:member(H, Hashes) of
        true -> {true, lists:delete(H, Hashes)};
        false -> false
    end;
verify_backup(_, _) -> false.
