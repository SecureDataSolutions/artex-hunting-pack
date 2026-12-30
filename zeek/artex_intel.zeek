# ARTEX / CyberStrikeAI intel for Zeek (Security Onion, Corelight, vanilla Zeek)
# 1. Copy feeds/artex_intel.dat to your intel directory (Security Onion: /opt/so/saltstack/local/salt/zeek/policy/intel/)
# 2. @load this script from local.zeek
# Hits land in intel.log; notices in notice.log.

@load base/frameworks/intel
@load policy/frameworks/intel/seen
@load policy/frameworks/intel/do_notice

redef Intel::read_files += { "/opt/zeek/share/zeek/site/intel/artex_intel.dat" };  # adjust path

# feeds/artex_intel.dat sets meta.do_notice=T, so every hit also raises Intel::Notice.

module ArtexHunt;

export {
    redef enum Notice::Type += { LLM_API_From_Server };
    ## Put your server subnets here. LLM API egress from these is unusual.
    const server_nets: set[subnet] = { 10.10.0.0/16 } &redef;
    const llm_sni_patterns = /(^|\.)(api\.deepseek\.com|open\.bigmodel\.cn|xcai\.pro)$/ &redef;
}

# Uses the client's hello, not a finished handshake, so blocked and failed attempts are reported too.
event ssl_extension_server_name(c: connection, is_client: bool, names: string_vec)
    {
    if ( ! is_client || |names| == 0 ) return;
    if ( c$id$orig_h !in server_nets ) return;
    if ( llm_sni_patterns !in names[0] ) return;
    NOTICE([$note=LLM_API_From_Server, $conn=c,
            $msg=fmt("Server %s contacted LLM API %s", c$id$orig_h, names[0]),
            $identifier=cat(c$id$orig_h, names[0]),
            $suppress_for=1hr]);
    }
