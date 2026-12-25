##! Notices for agentic offensive frameworks: tools that name themselves, implant check-ins,
##! C2 banners, and one source rotating tool families at machine speed. TLP:CLEAR.
##! Load with:  @load ./agentic   Tested in CI against synthetic traffic (tests/run_zeek.sh).

@load base/protocols/http
@load base/frameworks/notice
@load base/frameworks/sumstats
@load base/frameworks/signatures
@load-sigs ./agentic.sig

module Agentic;

export {
    redef enum Notice::Type += {
        ## A framework's own default user agent.
        Framework_User_Agent,
        ## An implant calling home (CyberStrikeAI /check_in or CSB1, Wisp /api/b/<id>/beacon).
        Implant_Checkin,
        ## A C2 server identified itself in the HTTP Server header.
        C2_Server_Banner,
        ## The bot from the PentestCode download-site campaign (TCP 406 / 408).
        PentestCode_Bot,
        ## %OS% came back expanded: a web shell on this Windows server executed a command.
        WebShell_OS_Probe,
        ## One source sent many requests while switching between several tool families.
        Tool_Family_Rotation,
    };

    const framework_ua =
        /^([aA][rR][tT][eE][xX]|[aA][nN][tT][iI][fF][oO][xX])-(enrich|selfupdate|pentest|audit|readonly|spawn|verify|worker|recon|judge|agent|auth|i[0-9]{4,7}).*/ |
        /^norma\/[0-9].*/ |
        /^Mozilla\/5\.0 \((spa-api-recon|artex-recon).*/ |
        /^HexStrike-(HTTP-Framework|BrowserAgent)\/.*/ |
        /^Mozilla\/5\.0 \(Compatible Exploit\)$/ |
        /.*CyberStrikeAI-WebShell\/.*/ |
        /.*RedAmon(-AISurfaceRecon|-JsRecon)?\/[0-9].*/ |
        /^BugtraceAI\/[0-9].*/ &redef;

    ## Rotation: at least this many requests in the window...
    const rotation_requests = 20.0 &redef;
    ## ...from at least this many tool families.
    const rotation_families = 3 &redef;
    ## Zeek counts in fixed windows, so a short burst that straddles a boundary can be missed.
    ## zeek/agentic_hunt.py uses a true sliding window over the logs and does not have this gap.
    const rotation_window = 1min &redef;
    ## NAT gateways, proxies and approved scanners that legitimately mix clients.
    const rotation_ignore: set[subnet] = {} &redef;
}

redef record connection += { agentic_implant_token: bool &default=F; agentic_ws_key: bool &default=F; };

function ua_family(ua: string): string
    {
    local l = to_lower(ua);
    if ( /^curl\// in l ) return "curl";
    if ( /^wget/ in l ) return "wget";
    if ( /^python/ in l ) return "python";
    if ( /^go-http-client/ in l ) return "go";
    if ( /nuclei|nikto|sqlmap|gobuster|fuzz faster|wfuzz|nmap/ in l ) return "scanner";
    if ( /headlesschrome/ in l ) return "headless";
    if ( /^mozilla\// in l ) return "browser";
    return "other";
    }

event zeek_init()
    {
    local r_all = SumStats::Reducer($stream="agentic.requests", $apply=set(SumStats::SUM));
    local r_fam = SumStats::Reducer($stream="agentic.families", $apply=set(SumStats::UNIQUE));
    SumStats::create([$name="agentic-tool-rotation", $epoch=rotation_window, $reducers=set(r_all, r_fam),
        $threshold=1.0,
        $threshold_val(key: SumStats::Key, result: SumStats::Result): double =
            {
            if ( "agentic.requests" !in result || "agentic.families" !in result ) return 0.0;
            return (result["agentic.requests"]$sum >= rotation_requests &&
                    result["agentic.families"]$unique >= rotation_families) ? 1.0 : 0.0;
            },
        $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
            {
            NOTICE([$note=Tool_Family_Rotation, $src=key$host,
                $msg=fmt("%s sent %.0f requests from %d tool families within %s", key$host,
                         result["agentic.requests"]$sum, result["agentic.families"]$unique, rotation_window),
                $identifier=cat(key$host), $suppress_for=1hr]);
            }]);
    }

event http_header(c: connection, is_orig: bool, name: string, value: string)
    {
    if ( is_orig )
        {
        if ( name == "X-IMPLANT-TOKEN" ) c$agentic_implant_token = T;
        else if ( name == "SEC-WEBSOCKET-KEY" && value == "dGhlIHNhbXBsZSBub25jZQ==" ) c$agentic_ws_key = T;
        else if ( name == "USER-AGENT" && framework_ua == value )
            NOTICE([$note=Framework_User_Agent, $conn=c, $msg=fmt("Offensive agent framework user agent: %s", value),
                    $identifier=cat(c$id$orig_h, value), $suppress_for=10min]);
        }
    else if ( name == "SERVER" && /^c2live\// in value )
        NOTICE([$note=C2_Server_Banner, $conn=c, $msg=fmt("Wisp C2 server banner: %s", value),
                $identifier=cat(c$id$orig_h, c$id$resp_h), $suppress_for=10min]);
    }

event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)
    {
    if ( ! is_orig || ! c?$http ) return;
    local uri = c$http?$uri ? c$http$uri : "";
    local what = "";

    if ( /\/check_in/ in uri && c$agentic_implant_token ) what = "CyberStrikeAI check-in";
    else if ( /^\/api\/b\/[^\/?]+\/beacon(\?|$)/ in uri ) what = "Wisp beacon";
    if ( what != "" )
        NOTICE([$note=Implant_Checkin, $conn=c, $msg=fmt("%s from %s to %s", what, c$id$orig_h, c$id$resp_h),
                $identifier=cat(c$id$orig_h, c$id$resp_h, what), $suppress_for=10min]);

    if ( (c$id$resp_p == 406/tcp && c$agentic_ws_key) || (c$id$resp_p == 408/tcp && /^\/task\// in uri) )
        NOTICE([$note=PentestCode_Bot, $conn=c, $msg=fmt("PentestCode campaign bot traffic to %s:%s", c$id$resp_h, c$id$resp_p),
                $identifier=cat(c$id$orig_h, c$id$resp_h), $suppress_for=10min]);

    c$agentic_implant_token = F;
    c$agentic_ws_key = F;

    if ( Site::is_local_addr(c$id$orig_h) || c$id$orig_h in rotation_ignore ) return;
    local key = SumStats::Key($host=c$id$orig_h);
    SumStats::observe("agentic.requests", key, SumStats::Observation($num=1));
    if ( c$http?$user_agent )
        SumStats::observe("agentic.families", key, SumStats::Observation($str=ua_family(c$http$user_agent)));
    }

event signature_match(state: signature_state, msg: string, data: string)
    {
    local c = state$conn;
    if ( state$sig_id == "agentic-osprobe-windows" )
        NOTICE([$note=WebShell_OS_Probe, $conn=c, $msg=fmt("Web shell executed a command on %s (CyberStrikeAI OS probe expanded)", c$id$resp_h),
                $identifier=cat(c$id$resp_h), $suppress_for=10min]);
    else if ( state$sig_id == "agentic-csb1" )
        NOTICE([$note=Implant_Checkin, $conn=c, $msg=fmt("CyberStrikeAI TCP beacon (CSB1) from %s to %s", c$id$orig_h, c$id$resp_h),
                $identifier=cat(c$id$orig_h, c$id$resp_h), $suppress_for=10min]);
    }
