-module(nortix_listener).
-export([start_link/0, init/0]).

start_link() -> {ok, proc_lib:spawn_link(?MODULE, init, [])}.

init() ->
    Port = nortix_cfg:get(<<"listen_port">>, 8443),
    Dir = nortix_cfg:data_dir(),
    {ok, L} = ssl:listen(Port,
        [inet6, {ipv6_v6only, false},
         {certfile, filename:join(Dir, "cert.pem")}, {keyfile, filename:join(Dir, "key.pem")},
         {versions, ['tlsv1.3', 'tlsv1.2']}, binary, {packet, 4}, {packet_size, 65536}, {active, false},
         {reuseaddr, true}, {backlog, 512}, {nodelay, true}, {keepalive, true},
         {send_timeout, 60000}, {send_timeout_close, true}]),
    logger:notice("Nortix Talk server listening on TCP ~p (TLS IPv4+IPv6)", [Port]),
    accept(L).

accept(L) ->
    case ssl:transport_accept(L) of
        {ok, TS} ->
            Pid = spawn(nortix_conn, start, []),
            case ssl:controlling_process(TS, Pid) of
                ok -> Pid ! {socket, TS};
                _ -> catch ssl:close(TS), exit(Pid, kill)
            end,
            accept(L);
        {error, closed} -> exit(listener_closed);
        {error, _} -> timer:sleep(100), accept(L)
    end.
