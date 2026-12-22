%% Owns the ETS tables: online connections, session token mappings, e-mail flows, rate limits.
-module(nortix_hub).
-behaviour(gen_server).
-export([start_link/0, init/1, handle_call/3, handle_cast/2, handle_info/2]).
-export([online_add/2, online_del/2, online_pids/1, kick_all/2,
         tok_add/2, tok_del/2, kick_tok/1, push_user/2,
         flow_new/1, flow_check/3, flow_peek/2, flow_bump/1, flow_del/1, allow/3,
         devreq_put/3, devreq_get/2, devreq_list/1, devreq_del/2]).

start_link() -> gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

init([]) ->
    ets:new(nortix_online, [named_table, public, bag]),
    ets:new(nortix_tok, [named_table, public, bag]),
    ets:new(nortix_flows, [named_table, public, set]),
    ets:new(nortix_lim, [named_table, public, bag]),
    erlang:send_after(1800000, self(), janitor),
    {ok, #{}}.

handle_call(_, _, S) -> {reply, ok, S}.
handle_cast(_, S) -> {noreply, S}.
handle_info(janitor, S) ->
    spawn(fun() -> catch nortix_db:purge() end),
    Now = nortix_util:now_s(),
    ets:select_delete(nortix_flows, [{{'_', #{exp => '$1'}}, [{'<', '$1', Now}], [true]}]),
    ets:select_delete(nortix_lim, [{{'_', '$1', '_'}, [{'<', '$1', Now - 7200}], [true]}]),
    erlang:send_after(1800000, self(), janitor),
    {noreply, S};
handle_info(_, S) -> {noreply, S}.

online_add(Uid, Pid) -> ets:insert(nortix_online, {Uid, Pid}), ok.
online_del(Uid, Pid) -> ets:delete_object(nortix_online, {Uid, Pid}), ok.
online_pids(Uid) -> [P || {_, P} <- ets:lookup(nortix_online, Uid)].

tok_add(TokHash, Pid) -> ets:insert(nortix_tok, {TokHash, Pid}), ok.
tok_del(TokHash, Pid) -> ets:delete_object(nortix_tok, {TokHash, Pid}), ok.
kick_tok(TokHash) -> [P ! kick || {_, P} <- ets:lookup(nortix_tok, TokHash)], ok.

%% Push a control frame (e.g. login_alert) to all online mailboxes of a user (primary + linked devices).
push_user(Uid, Map) ->
    [P ! {push, Map} || P <- online_pids(Uid)],
    [begin
         Did = element(2, D),
         [P ! {push, Map} || P <- online_pids(Did)]
     end || D <- nortix_db:devices_of(Uid)],
    ok.

%% the new login lives on another phone (or the account was deleted): disconnect every other connection
kick_all(Uid, Except) -> [P ! kick || P <- online_pids(Uid), P =/= Except], ok.

%% pending "link this device" requests (10 minutes)
devreq_put(Uid, Did, Map) ->
    ets:insert(nortix_flows, {{devreq, Uid, Did}, Map#{exp => nortix_util:now_s() + 600}}), ok.
devreq_get(Uid, Did) ->
    Now = nortix_util:now_s(),
    case ets:lookup(nortix_flows, {devreq, Uid, Did}) of
        [{_, #{exp := Exp} = M}] when Exp > Now -> {ok, M};
        _ -> none
    end.
devreq_list(Uid) ->
    Now = nortix_util:now_s(),
    [M || {_, #{exp := Exp} = M} <- ets:match_object(nortix_flows, {{devreq, Uid, '_'}, '_'}), Exp > Now].
devreq_del(Uid, Did) -> ets:delete(nortix_flows, {devreq, Uid, Did}), ok.

flow_new(Flow) ->
    Id = nortix_util:rand_hex(16),
    ets:insert(nortix_flows, {Id, Flow#{exp => nortix_util:now_s() + 600, tries => 0}}),
    Id.

%% right code -> {ok, Flow} (single use); wrong code counts as an attempt (5 max)
flow_check(Id, Kind, Code) ->
    Now = nortix_util:now_s(),
    case ets:lookup(nortix_flows, Id) of
        [{_, #{kind := Kind, exp := Exp, code := Right, tries := T} = F}] when Exp > Now ->
            case T + 1 > 5 of
                true -> ets:delete(nortix_flows, Id), {error, <<"tries">>};
                false ->
                    case nortix_util:eq(Code, Right) of
                        true -> ets:delete(nortix_flows, Id), {ok, F};
                        false -> ets:insert(nortix_flows, {Id, F#{tries := T + 1}}), {error, <<"code">>}
                    end
            end;
        _ -> {error, <<"expired">>}
    end.

%% Read a flow without consuming it. Used to verify the account signature before the code is checked.
flow_peek(Id, Kind) ->
    Now = nortix_util:now_s(),
    case ets:lookup(nortix_flows, Id) of
        [{_, #{kind := Kind, exp := Exp} = F}] when Exp > Now -> {ok, F};
        _ -> {error, <<"expired">>}
    end.

%% Count a failed signature attempt against the same 5-try limit as a wrong code.
flow_bump(Id) ->
    Now = nortix_util:now_s(),
    case ets:lookup(nortix_flows, Id) of
        [{_, #{exp := Exp, tries := T} = F}] when Exp > Now ->
            case T + 1 > 5 of
                true -> ets:delete(nortix_flows, Id);
                false -> ets:insert(nortix_flows, {Id, F#{tries := T + 1}})
            end;
        _ -> ok
    end,
    ok.

flow_del(Id) -> ets:delete(nortix_flows, Id), ok.

%% sliding-window limiter: at most Max events per Win seconds for Key
allow(Key, Max, Win) ->
    Now = nortix_util:now_s(),
    Cut = Now - Win,
    [ets:delete_object(nortix_lim, O) || {_, T, _} = O <- ets:lookup(nortix_lim, Key), T =< Cut],
    case length(ets:lookup(nortix_lim, Key)) >= Max of
        true -> false;
        false -> ets:insert(nortix_lim, {Key, Now, erlang:unique_integer()}), true
    end.
