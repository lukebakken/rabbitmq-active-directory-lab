#!/usr/bin/env escript
%% -*- mode: erlang; coding: utf-8 -*-
%%! -noshell
%%
%% Checks and test runs against the AD lab. Reads matrix.config next to this
%% script (or $ADLAB_MATRIX) and the secrets file New-AdLab.ps1 writes. Never
%% prints a password, and opens no listening sockets.
%%
%%   adlab.escript check  SECRETS         accounts, policies and msDS-PrincipalName
%%   adlab.escript search SECRETS         raw equality-match searches
%%   adlab.escript state  SECRETS         badPwdCount and lockoutTime of watched accounts
%%   adlab.escript unlock SECRETS         clear lockoutTime of watched accounts
%%   adlab.escript matrix SECRETS LABEL   rabbit_auth_backend_ldap login matrix
%%
%% Run `matrix` from the root of a rabbitmq-server checkout with
%% deps/rabbitmq_auth_backend_ldap built: it loads deps/*/ebin from there.

main(["check", Secrets]) -> check(load(Secrets));
main(["search", Secrets]) -> search(load(Secrets));
main(["state", Secrets]) -> state(load(Secrets), show);
main(["unlock", Secrets]) -> state(load(Secrets), unlock);
main(["matrix", Secrets, Label]) -> matrix(load(Secrets), Label);
main(_) ->
    io:format(standard_error,
              "usage: adlab.escript check|search|state|unlock SECRETS~n"
              "       adlab.escript matrix SECRETS LABEL~n", []),
    halt(2).

%% Configuration

load(SecretsFile) ->
    ok = check_mode(SecretsFile),
    Matrix = case os:getenv("ADLAB_MATRIX") of
                 false -> filename:join(filename:dirname(escript:script_name()), "matrix.config");
                 Path -> Path
             end,
    C0 = maps:from_list(consult(Matrix)),
    S = maps:from_list(consult(SecretsFile)),
    Passwords = maps:from_list(maps:get(fixed_passwords, C0, []) ++ maps:get(passwords, S)),
    C = resolve(C0, Passwords),
    C#{passwords => Passwords}.

consult(File) ->
    case file:consult(File) of
        {ok, Terms} -> Terms;
        {error, E} -> fail("can't read ~ts: ~ts", [File, file:format_error(E)])
    end.

check_mode(File) ->
    case file:read_file_info(File) of
        {ok, #{mode := Mode}} when Mode band 8#077 =/= 0 ->
            fail("~ts is readable by other users; run chmod 600 on it", [File]);
        {ok, _} -> ok;
        {error, E} -> fail("can't read ~ts: ~ts", [File, file:format_error(E)])
    end.

resolve({secret, Key}, Passwords) ->
    case maps:find(Key, Passwords) of
        {ok, PW} -> b2l(PW);
        error -> fail("no secret named ~ts in the secrets file", [Key])
    end;
resolve(M, P) when is_map(M) -> maps:map(fun(_, V) -> resolve(V, P) end, M);
resolve(L, P) when is_list(L) -> [resolve(E, P) || E <- L];
resolve(T, P) when is_tuple(T) -> list_to_tuple(resolve(tuple_to_list(T), P));
resolve(V, _) -> V.

fail(Fmt, Args) ->
    io:format(standard_error, Fmt ++ "~n", Args),
    halt(1).

password(C, Key) ->
    case maps:find(Key, maps:get(passwords, C)) of
        {ok, PW} -> PW;
        error -> fail("no password named ~ts", [Key])
    end.

domain(C, Name) ->
    case lists:keyfind(Name, 1, maps:get(domains, C)) of
        {_, Server, Base} -> {Server, Base};
        false -> fail("unknown domain ~ts", [Name])
    end.

%% LDAP helpers

b2l(B) when is_binary(B) -> binary_to_list(B);
b2l(L) when is_list(L) -> L.

%% eldap takes and returns strings as lists of UTF-8 bytes.
to_ldap(V) -> binary_to_list(unicode:characters_to_binary(V)).

show(V) when is_list(V) ->
    case unicode:characters_to_list(list_to_binary(V)) of
        L when is_list(L) -> L;
        _ -> io_lib:format("~0p", [V])
    end;
show(V) when is_binary(V) ->
    case unicode:characters_to_list(V) of
        L when is_list(L) -> L;
        _ -> io_lib:format("~0p", [V])
    end.

with_bind(Server, Port, DN, Pass, Fun) ->
    case eldap:open([Server], [{port, Port}, {timeout, 10000}]) of
        {ok, H} ->
            try
                case eldap:simple_bind(H, to_ldap(DN), b2l(Pass)) of
                    ok -> Fun(H);
                    Err -> {bind_failed, Err}
                end
            after
                eldap:close(H)
            end;
        Err ->
            {open_failed, Err}
    end.

with_admin(C, Domain, Fun) ->
    {Server, _} = domain(C, Domain),
    {_, DN, PW} = lists:keyfind(Domain, 1, maps:get(admins, C)),
    with_bind(Server, 389, DN, PW, Fun).

attr(Name, Attrs) ->
    case [V || {A, V} <- Attrs, string:equal(A, Name, true)] of
        [[V]] -> show(V);
        [Vs] -> lists:join(",", [show(V) || V <- Vs]);
        [] -> "-"
    end.

find_account(C, Domain, Sam, Attrs) ->
    {_, Base} = domain(C, Domain),
    with_admin(C, Domain,
               fun(H) ->
                       eldap:search(H, [{base, Base}, {scope, eldap:wholeSubtree()},
                                        {filter, eldap:equalityMatch("sAMAccountName", to_ldap(Sam))},
                                        {attributes, Attrs}])
               end).

account_dn(C, Domain, Sam) ->
    case find_account(C, Domain, Sam, ["objectClass"]) of
        {ok, {eldap_search_result, [{eldap_entry, DN, _}], _, _}} -> DN;
        Other -> fail("~ts\\~ts: ~0tp", [Domain, Sam, Other])
    end.

section(T) -> io:format("~n== ~ts~n", [T]).

%% check

check(C) ->
    section("admin binds"),
    [io:format("~ts as ~ts: ~0p~n", [D, DN, with_admin(C, D, fun(_) -> ok end)])
     || {D, DN, _} <- maps:get(admins, C)],
    section("lockout policy"),
    [policy(C, D) || {D, _, _} <- maps:get(domains, C)],
    section("accounts"),
    case [A || A <- maps:get(accounts, C), account(C, A) =/= ok] of
        [] -> ok;
        _ ->
            io:format("~nStopping: an account is missing or its password is wrong, "
                      "and further binds would count towards lockout.~n"),
            halt(1)
    end,
    {LookupDN, LookupPW} = maps:get(lookup_bind, C),
    section(io_lib:format("msDS-PrincipalName, bound as ~ts", [LookupDN])),
    {AmerServer, AmerBase} = domain(C, "AMER"),
    {EmeaServer, EmeaBase} = domain(C, "EMEA"),
    [principal_name(LookupDN, LookupPW, S, P, B)
     || {S, P, B} <- [{AmerServer, 389, AmerBase}, {EmeaServer, 389, EmeaBase},
                      {AmerServer, 3268, AmerBase}]],
    ok.

policy(C, Domain) ->
    {_, Base} = domain(C, Domain),
    R = with_admin(C, Domain,
                   fun(H) ->
                           eldap:search(H, [{base, Base}, {scope, eldap:baseObject()},
                                            {filter, eldap:present("objectClass")},
                                            {attributes, ["lockoutThreshold", "lockoutDuration",
                                                          "lockOutObservationWindow", "minPwdLength",
                                                          "pwdProperties"]}])
                   end),
    case R of
        {ok, {eldap_search_result, [{eldap_entry, _, A}], _, _}} ->
            io:format("~ts: lockoutThreshold=~ts lockoutDuration=~ts window=~ts minPwdLength=~ts pwdProperties=~ts~n",
                      [Base, attr("lockoutThreshold", A), attr("lockoutDuration", A),
                       attr("lockOutObservationWindow", A), attr("minPwdLength", A),
                       attr("pwdProperties", A)]);
        Other ->
            io:format("~ts: ~0tp~n", [Base, Other])
    end.

account(C, {Domain, Sam, UPN, PwKey}) ->
    {Server, _} = domain(C, Domain),
    R = find_account(C, Domain, Sam, ["userPrincipalName", "userAccountControl", "pwdLastSet",
                                      "badPwdCount", "lockoutTime"]),
    case R of
        {ok, {eldap_search_result, [{eldap_entry, DN, A}], _, _}} ->
            UAC = list_to_integer(attr("userAccountControl", A)),
            Bind = case with_bind(Server, 389, show(DN), password(C, PwKey), fun(_) -> ok end) of
                       ok -> "ok";
                       Err -> lists:flatten(io_lib:format("~0p", [Err]))
                   end,
            UpnNote = case attr("userPrincipalName", A) of
                          UPN -> "";
                          _ -> io_lib:format(" (expected ~ts)", [UPN])
                      end,
            io:format("~ts\\~ts~n  dn=~ts~n  upn=~ts~ts~n"
                      "  disabled=~ts password_never_expires=~ts badPwdCount=~ts lockoutTime=~ts~n"
                      "  bind with configured password: ~ts~n",
                      [Domain, Sam, show(DN), attr("userPrincipalName", A), UpnNote,
                       yn(UAC band 2), yn(UAC band 16#10000),
                       attr("badPwdCount", A), attr("lockoutTime", A), Bind]),
            case Bind of "ok" -> ok; _ -> failed end;
        {ok, {eldap_search_result, Entries, _, _}} ->
            io:format("~ts\\~ts: ~b entries~n", [Domain, Sam, length(Entries)]),
            failed;
        Other ->
            io:format("~ts\\~ts: ~0tp~n", [Domain, Sam, Other]),
            failed
    end.

yn(0) -> "no";
yn(_) -> "yes".

principal_name(BindDN, Pass, Server, Port, Base) ->
    R = with_bind(Server, Port, BindDN, Pass,
                  fun(H) ->
                          eldap:search(H, [{base, Base}, {scope, eldap:wholeSubtree()},
                                           {filter, eldap:equalityMatch("sAMAccountName", "USER")},
                                           {attributes, ["msDS-PrincipalName"]}])
                  end),
    io:format("~ts:~b base=~ts~n", [Server, Port, Base]),
    case R of
        {ok, {eldap_search_result, Entries, Refs, _}} ->
            [io:format("  ~ts  msDS-PrincipalName=~ts~n", [show(DN), attr("msDS-PrincipalName", A)])
             || {eldap_entry, DN, A} <- Entries],
            [io:format("  referral ~0p~n", [Ref]) || Ref <- Refs],
            Entries =:= [] andalso io:format("  no entries~n");
        Other ->
            io:format("  ~0tp~n", [Other])
    end.

%% search

search(C) ->
    {BindDN, Pass} = maps:get(lookup_bind, C),
    {Server, Base} = domain(C, "AMER"),
    [begin
         R = with_bind(Server, Port, BindDN, Pass,
                       fun(H) -> [{Label, Value, search_one(H, Base, Kind, Value)}
                                  || {Label, Kind, Value} <- maps:get(searches, C)]
                       end),
         case R of
             Rows when is_list(Rows) ->
                 [io:format("~b\t~ts\t~ts\t~ts~n", [Port, Label, show(Value), Out])
                  || {Label, Value, Out} <- Rows];
             Err ->
                 io:format("~b\t~0tp~n", [Port, Err])
         end
     end || Port <- [389, 3268]],
    ok.

search_one(H, _Base, base, DN) ->
    format_search(eldap:search(H, [{base, to_ldap(DN)}, {scope, eldap:baseObject()},
                                   {filter, eldap:present("objectClass")},
                                   {attributes, ["distinguishedName"]}]));
search_one(H, Base, Attr, Value) ->
    format_search(eldap:search(H, [{base, Base}, {scope, eldap:wholeSubtree()},
                                   {filter, eldap:equalityMatch(Attr, to_ldap(Value))},
                                   {attributes, [Attr]}])).

format_search({ok, {eldap_search_result, Entries, _, _}}) ->
    lists:join(" | ", [[show(DN), " ", lists:join(",", [[A, "=", attr(A, As)] || {A, _} <- As])]
                       || {eldap_entry, DN, As} <- Entries]);
format_search(Other) ->
    io_lib:format("~0tp", [Other]).

%% state and unlock

state(C, Mode) ->
    [begin
         DN = account_dn(C, D, Sam),
         Mode =:= unlock andalso
             with_admin(C, D, fun(H) -> eldap:modify(H, DN, [eldap:mod_replace("lockoutTime", ["0"])]) end),
         io:format("~ts\\~ts\t~ts~n", [D, Sam, account_state(C, D, DN)])
     end || {D, Sam} <- maps:get(watch, C)],
    ok.

%% badPwdCount is not replicated, so it is read on the account's own DC.
account_state(C, Domain, DN) ->
    R = with_admin(C, Domain,
                   fun(H) ->
                           eldap:search(H, [{base, DN}, {scope, eldap:baseObject()},
                                            {filter, eldap:present("objectClass")},
                                            {attributes, ["badPwdCount", "lockoutTime"]}])
                   end),
    case R of
        {ok, {eldap_search_result, [{eldap_entry, _, A}], _, _}} ->
            io_lib:format("bad=~ts lock=~ts", [attr("badPwdCount", A), attr("lockoutTime", A)]);
        Other ->
            io_lib:format("~0tp", [Other])
    end.

%% matrix

matrix(C, Label) ->
    [code:add_patha(P) || P <- filelib:wildcard("deps/*/ebin")],
    case application:load(rabbitmq_auth_backend_ldap) of
        ok -> ok;
        Err -> fail("can't load rabbitmq_auth_backend_ldap (~0p); run from a rabbitmq-server checkout", [Err])
    end,
    ok = logger:set_primary_config(level, warning),
    put(worker_pool_worker, true),
    Watched = [{D, Sam, account_dn(C, D, Sam), watch_password(C, D, Sam)}
               || {D, Sam} <- maps:get(watch, C)],
    ok = preflight(C, Watched),
    io:format("label\tconfig\tname\tpassword\tattempts\tresult\tdn~ts~n",
              [[[$\t, D, $\\, S, " before", $\t, D, $\\, S, " after"] || {D, S, _, _} <- Watched]]),
    [run_case(Label, C, Watched, Cfg, Case)
     || {Cfg, Overrides} <- maps:get(configs, C),
        Case <- cases_for(C, Cfg, maps:get(cases, C)),
        ok =:= apply_config(C, Overrides)],
    ok.

watch_password(C, D, Sam) ->
    case [K || {D1, S1, _, K} <- maps:get(accounts, C), D1 =:= D, S1 =:= Sam] of
        [K] -> password(C, K);
        _ -> fail("watched account ~ts\\~ts is not in accounts", [D, Sam])
    end.

%% Every case binds as each watched account and as the lookup accounts, so a
%% wrong password would lock them out within a few cases. Bind once with each
%% before running anything.
preflight(C, Watched) ->
    [Server | _] = proplists:get_value(servers, maps:get(defaults, C)),
    Binds = [{domain_server(C, D), DN, PW} || {D, _, DN, PW} <- Watched]
        ++ lists:usort([{Server, DN, PW} || {_, Overrides} <- maps:get(configs, C),
                                            {dn_lookup_bind, {DN, PW}} <- Overrides]),
    Failed = [{DN, R} || {S, DN, PW} <- Binds,
                         ok =/= (R = with_bind(S, 389, show(DN), PW, fun(_) -> ok end))],
    case Failed of
        [] -> ok;
        _ ->
            [io:format(standard_error, "preflight bind failed for ~ts: ~0p~n", [show(DN), R])
             || {DN, R} <- Failed],
            halt(1)
    end.

domain_server(C, D) -> element(1, domain(C, D)).

cases_for(C, Cfg, Cases) ->
    Overrides = proplists:get_value(Cfg, maps:get(configs, C)),
    [Case || {Only, _, _, _} = Case <- Cases,
             Only =:= all
                 orelse (Only =:= other_bind andalso lists:keymember(other_bind, 1, Overrides))
                 orelse (is_list(Only) andalso lists:member(Cfg, Only))].

apply_config(C, Overrides) ->
    purge(),
    Env = Overrides ++ maps:get(defaults, C),
    [ok = application:set_env(rabbitmq_auth_backend_ldap, K, V) || {K, V} <- lists:reverse(Env)],
    ok.

run_case(Label, C, Watched, Cfg, {_Only, Name, PwKey, Attempts}) ->
    reset_watched(C, Watched),
    Before = [account_state(C, D, DN) || {D, _, DN, _} <- Watched],
    AuthProps = case PwKey of
                    none -> [];
                    _ -> [{password, iolist_to_binary(password(C, PwKey))}]
                end,
    Results = [login(Name, AuthProps) || _ <- lists:seq(1, Attempts)],
    purge(),
    After = [account_state(C, D, DN) || {D, _, DN, _} <- Watched],
    {Res, Detail} = lists:last(Results),
    io:format("~ts\t~ts\t~ts\t~ts\t~b\t~ts\t~ts~ts~n",
              [Label, Cfg, show(Name), key_label(PwKey), Attempts, Res, Detail,
               [[$\t, B, $\t, A] || {B, A} <- lists:zip(Before, After)]]).

key_label(none) -> "none";
key_label(K) -> K.

login(Name, AuthProps) ->
    try rabbit_auth_backend_ldap:user_login_authentication(Name, AuthProps) of
        {ok, {auth_user, _User, _Tags, Impl}} ->
            {"ok", show(element(2, Impl()))};
        {refused, Fmt, Args} ->
            {"refused", lists:flatten(io_lib:format(Fmt, Args))};
        {error, E} ->
            {"error", lists:flatten(io_lib:format("~0tp", [E]))}
    catch
        Class:Reason ->
            {"crash", lists:flatten(io_lib:format("~0tp:~0tp", [Class, Reason]))}
    end.

reset_watched(C, Watched) ->
    [begin
         with_admin(C, D, fun(H) -> eldap:modify(H, DN, [eldap:mod_replace("lockoutTime", ["0"])]) end),
         %% A successful bind as the account resets its badPwdCount.
         with_bind(domain_server(C, D), 389, show(DN), PW, fun(_) -> ok end)
     end || {D, _, DN, PW} <- Watched],
    ok.

%% Close the plugin's pooled connections, which live in this process because
%% the plugin runs inline here.
purge() ->
    case get(ldap_conns) of
        undefined -> ok;
        Conns ->
            [begin unlink(Pid), exit(Pid, closed) end || Pid <- maps:values(Conns)],
            erase(ldap_conns),
            ok
    end.
