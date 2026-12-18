%% Non-blocking GeoIP helper using cached ipwho.is lookups (no external dependencies).
-module(nortix_geo).
-export([lookup/1, cached/1, warm_async/1, mask_ip/1]).

-define(CACHE_TTL, 86400).

cached(IpBin) ->
    Ip = clean_ip(IpBin),
    case is_public_ip(Ip) of
        false -> {<<>>, <<>>};
        true ->
            Now = nortix_util:now_s(),
            case catch ets:lookup(nortix_flows, {geo, Ip}) of
                [{_, #{city := C, country := Co, exp := E}}] when E > Now -> {C, Co};
                _ -> none
            end
    end.

lookup(IpBin) ->
    Ip = clean_ip(IpBin),
    case is_public_ip(Ip) of
        false -> {<<>>, <<>>};
        true ->
            case cached(Ip) of
                {C, Co} -> {C, Co};
                none -> fetch_and_cache(Ip)
            end
    end.

warm_async(IpBin) ->
    Ip = clean_ip(IpBin),
    case cached(Ip) of
        none -> spawn(fun() -> catch fetch_and_cache(Ip) end), ok;
        _ -> ok
    end.

fetch_and_cache(Ip) ->
    case query_ipwhois(Ip) of
        {C, Co} when C =/= <<>>; Co =/= <<>> ->
            catch ets:insert(nortix_flows, {{geo, Ip}, #{city => C, country => Co, exp => nortix_util:now_s() + ?CACHE_TTL}}),
            {C, Co};
        _ ->
            {<<>>, <<>>}
    end.

query_ipwhois(Ip) ->
    Url = "https://ipwho.is/" ++ binary_to_list(Ip) ++ "?fields=success,city,country",
    SslOpts = try
        CAs = public_key:cacerts_get(),
        [{ssl, [{verify, verify_peer}, {cacerts, CAs}]}]
    catch _:_ -> [] end,
    case catch httpc:request(get, {Url, [{"User-Agent", "NortixServer/1.0"}]},
                             [{timeout, 1500}, {connect_timeout, 1200}] ++ SslOpts,
                             [{body_format, binary}]) of
        {ok, {{_, 200, _}, _, Body}} ->
            try json:decode(Body) of
                #{<<"success">> := true} = M ->
                    City = nortix_util:cut(nortix_util:trim(bin(maps:get(<<"city">>, M, <<>>))), 60),
                    Country = nortix_util:cut(nortix_util:trim(bin(maps:get(<<"country">>, M, <<>>))), 60),
                    {City, Country};
                _ -> {<<>>, <<>>}
            catch _:_ -> {<<>>, <<>>} end;
        _ -> {<<>>, <<>>}
    end.

bin(B) when is_binary(B) -> B;
bin(L) when is_list(L) -> list_to_binary(L);
bin(_) -> <<>>.

clean_ip(B) when is_binary(B) ->
    S0 = nortix_util:trim(B),
    S1 = case S0 of
        <<"::ffff:", Rest/binary>> -> Rest;
        <<"::FFFF:", Rest/binary>> -> Rest;
        _ -> S0
    end,
    case binary:split(S1, <<"%">>) of
        [H | _] -> H;
        _ -> S1
    end;
clean_ip(_) -> <<>>.

is_public_ip(<<>>) -> false;
is_public_ip(<<"?">>) -> false;
is_public_ip(Ip) ->
    case inet:parse_address(binary_to_list(Ip)) of
        {ok, {127, _, _, _}} -> false;
        {ok, {10, _, _, _}} -> false;
        {ok, {172, B, _, _}} when B >= 16, B =< 31 -> false;
        {ok, {192, 168, _, _}} -> false;
        {ok, {169, 254, _, _}} -> false;
        {ok, {0, _, _, _}} -> false;
        {ok, {100, B, _, _}} when B >= 64, B =< 127 -> false;
        {ok, {_, _, _, _}} -> true;
        {ok, {0, 0, 0, 0, 0, 0, 0, 1}} -> false;
        {ok, {0, 0, 0, 0, 0, 0, 0, 0}} -> false;
        {ok, {A, _, _, _, _, _, _, _}} when A >= 16#fe80, A =< 16#febf -> false;
        {ok, {A, _, _, _, _, _, _, _}} when A >= 16#fc00, A =< 16#fdff -> false;
        {ok, {_, _, _, _, _, _, _, _}} -> true;
        _ -> false
    end.

mask_ip(IpBin) ->
    Ip = clean_ip(IpBin),
    case inet:parse_address(binary_to_list(Ip)) of
        {ok, {A, B, _, _}} -> iolist_to_binary(io_lib:format("~B.~B.x.x", [A, B]));
        {ok, {A, B, _, _, _, _, _, _}} -> iolist_to_binary(io_lib:format("~.16B:~.16B::*", [A, B]));
        _ -> <<>>
    end.
