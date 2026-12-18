-module(nortix_sup).
-behaviour(supervisor).
-export([start_link/0, init/1]).

start_link() -> supervisor:start_link({local, ?MODULE}, ?MODULE, []).

init([]) ->
    Hub = #{id => nortix_hub, start => {nortix_hub, start_link, []}, restart => permanent},
    Lis = #{id => nortix_listener, start => {nortix_listener, start_link, []}, restart => permanent},
    {ok, {#{strategy => one_for_one, intensity => 10, period => 10}, [Hub, Lis]}}.
