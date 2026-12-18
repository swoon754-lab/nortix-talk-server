-module(nortix_cfg).
-export([load/0, get/1, get/2, data_dir/0]).

load() ->
    Path = os:getenv("NORTIX_CONFIG", "/usr/local/etc/nortix.json"),
    {ok, Bin} = file:read_file(Path),
    Map = json:decode(Bin),
    true = is_map(Map),
    persistent_term:put(nortix_cfg, Map),
    ok.

get(K) -> get(K, undefined).
get(K, Default) -> maps:get(K, persistent_term:get(nortix_cfg), Default).

data_dir() -> binary_to_list(get(<<"data_dir">>, <<"/var/db/nortix">>)).
