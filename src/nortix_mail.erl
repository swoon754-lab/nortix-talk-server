-module(nortix_mail).
-export([send/2]).

send(To, Code) ->
    case nortix_cfg:get(<<"smtp_host">>, <<>>) of
        <<>> ->
            case nortix_cfg:get(<<"log_codes">>, false) of
                true -> logger:warning("[mail disabled] verification code not logged"), ok;
                _ -> {error, no_smtp}
            end;
        Host ->
            try smtp(binary_to_list(Host), nortix_cfg:get(<<"smtp_port">>, 587), To, Code), ok
            catch _:E -> {error, E} end
    end.

tls_opts(Host) ->
    try
        CAs = public_key:cacerts_get(),
        [{verify, verify_peer}, {cacerts, CAs},
         {server_name_indication, Host},
         {customize_hostname_check, [{match_fun, public_key:pkix_verify_hostname_match_fun(https)}]},
         {active, false}, {packet, line}]
    catch _:_ ->
        %% no trusted CA list: do NOT fall back to verify_none (SMTP login + e-mail codes would be open to a man in the middle)
        erlang:error(no_cacerts)
    end.

smtp(Host, Port, To, Code) ->
    User = nortix_cfg:get(<<"smtp_user">>, <<>>),
    Pass = nortix_cfg:get(<<"smtp_pass">>, <<>>),
    From = nortix_cfg:get(<<"smtp_from">>, User),
    {ok, S0} = gen_tcp:connect(Host, Port, [binary, {active, false}, {packet, line}, {send_timeout, 15000}], 15000),
    {220, _} = rd(gen_tcp, S0),
    wr(gen_tcp, S0, "EHLO nortix.local"), {250, _} = rd(gen_tcp, S0),
    wr(gen_tcp, S0, "STARTTLS"), {220, _} = rd(gen_tcp, S0),
    {ok, S} = ssl:connect(S0, tls_opts(Host), 15000),
    wr(ssl, S, "EHLO nortix.local"), {250, _} = rd(ssl, S),
    Auth = base64:encode(<<0, User/binary, 0, Pass/binary>>),
    wr(ssl, S, ["AUTH PLAIN ", Auth]), {235, _} = rd(ssl, S),
    wr(ssl, S, ["MAIL FROM:<", From, ">"]), {250, _} = rd(ssl, S),
    wr(ssl, S, ["RCPT TO:<", To, ">"]), {250, _} = rd(ssl, S),
    wr(ssl, S, "DATA"), {354, _} = rd(ssl, S),
    Msg = ["From: Nortix Talk <", From, ">\r\n",
           "To: ", To, "\r\n",
           "Subject: Nortix Talk code ", Code, "\r\n",
           "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n",
           "Your Nortix Talk verification code: ", Code,
           "\r\nIt is valid for 10 minutes. If this was not you, ignore this e-mail.\r\n.\r\n"],
    ssl:send(S, Msg), {250, _} = rd(ssl, S),
    wr(ssl, S, "QUIT"),
    catch ssl:close(S),
    ok.

wr(M, S, Line) -> ok = M:send(S, [Line, "\r\n"]).

rd(M, S) -> rd(M, S, []).
rd(M, S, Acc) ->
    {ok, L} = M:recv(S, 0, 15000),
    <<C:3/binary, Sep, _/binary>> = L,
    Code = binary_to_integer(C),
    case Sep of
        $- -> rd(M, S, [L | Acc]);
        _ -> {Code, lists:reverse([L | Acc])}
    end.
