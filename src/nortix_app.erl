-module(nortix_app).
-behaviour(application).
-export([start/2, stop/1, boot/0]).

%% used by the rc.d script:  erl ... -s nortix_app boot
boot() ->
    {ok, _} = application:ensure_all_started(nortix),
    ok.

start(_Type, _Args) ->
    ok = nortix_cfg:load(),
    ok = nortix_db:init(),
    nortix_sup:start_link().

stop(_) -> ok.
