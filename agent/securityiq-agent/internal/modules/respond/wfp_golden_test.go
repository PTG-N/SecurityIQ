package respond

import (
	"fmt"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/sensors/etw/wfp"
)

// planText renders a plan one filter per line, for the golden test.
func planText(plan []wfpFilterSpec) string {
	var b strings.Builder
	for _, f := range plan {
		fmt.Fprintf(&b, "%s %s w%d %q", f.Layer, f.Action, f.Weight, f.Name)
		for _, c := range f.Conditions {
			b.WriteString(" " + string(c.Field) + "=")
			switch {
			case c.Field == fieldRemoteAddr:
				b.WriteString(c.Prefix.String())
			case c.Field == fieldAppID:
				b.WriteString(wfp.AppIDString(c.Blob))
			case c.Field == fieldUserID:
				b.WriteString(wfp.SDDL(c.SIDs))
			case c.Field == fieldProtocol:
				fmt.Fprint(&b, c.U8)
			case c.Field == fieldFlags:
				fmt.Fprintf(&b, "0x%x", c.U32)
			default:
				fmt.Fprint(&b, c.U16)
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

// goldenPlanInput is one control-plane host, one v6 prefix, one resolver
// per family and the agent permit on with one endpoint per family.
func goldenPlanInput() wfpPlanInput {
	return wfpPlanInput{Allow: pfx("203.0.113.10", "2001:db8::/64"), Resolvers: addrs("10.0.0.53", "fd00::53"),
		AgentAppID: utf16z(agentPath), AgentEndpoints: testEndpoints, Opts: agentOpts()}
}

// TestWFPPlanGolden pins the whole isolation plan. Any change here is a
// change to what an isolated Windows device can reach: update the text
// deliberately and say why in the commit.
func TestWFPPlanGolden(t *testing.T) {
	plan, err := buildWFPPlan(goldenPlanInput())
	if err != nil {
		t.Fatal(err)
	}
	if got := planText(plan); got != goldenPlan {
		t.Fatalf("plan differs from golden:\n%s", got)
	}
}

const goldenPlan = `ale_auth_connect_v4 block w0 "block all out"
ale_auth_connect_v4 permit w15 "permit loopback out" flags=0x1
ale_auth_connect_v4 permit w14 "permit dhcp out" ip_protocol=17 ip_local_port=68 ip_remote_port=67 ale_user_id=O:SYG:SYD:(A;;CC;;;SY)(A;;CC;;;LS)(A;;CC;;;NS)
ale_auth_connect_v4 permit w13 "permit dns 10.0.0.53" ip_remote_address=10.0.0.53/32 ip_remote_port=53 ip_protocol=17 ip_protocol=6 ale_user_id=O:SYG:SYD:(A;;CC;;;SY)(A;;CC;;;NS)
ale_auth_connect_v4 permit w11 "permit agent 203.0.113.10:443 out" ale_app_id=\device\harddiskvolume3\program files\securityiq\securityiq-agent.exe ale_user_id=O:SYG:SYD:(A;;CC;;;SY) ip_remote_address=203.0.113.10/32 ip_remote_port=443 ip_protocol=6
ale_auth_connect_v4 permit w12 "permit host 203.0.113.10/32 out" ip_remote_address=203.0.113.10/32 ale_app_id=\device\harddiskvolume3\program files\securityiq\securityiq-agent.exe ale_user_id=O:SYG:SYD:(A;;CC;;;SY)
ale_auth_recv_accept_v4 block w0 "block all in"
ale_auth_recv_accept_v4 permit w15 "permit loopback in" flags=0x1
ale_auth_recv_accept_v4 permit w14 "permit dhcp in" ip_protocol=17 ip_local_port=68 ip_remote_port=67 ale_user_id=O:SYG:SYD:(A;;CC;;;SY)(A;;CC;;;LS)(A;;CC;;;NS)
ale_auth_connect_v6 block w0 "block all out"
ale_auth_connect_v6 permit w15 "permit loopback out" flags=0x1
ale_auth_connect_v6 permit w14 "permit dhcpv6 out" ip_protocol=17 ip_local_port=546 ip_remote_port=547 ale_user_id=O:SYG:SYD:(A;;CC;;;SY)(A;;CC;;;LS)(A;;CC;;;NS)
ale_auth_connect_v6 permit w14 "permit ndp out" ip_protocol=58 ip_local_port=133 ip_local_port=135 ip_local_port=136
ale_auth_connect_v6 permit w13 "permit dns fd00::53" ip_remote_address=fd00::53/128 ip_remote_port=53 ip_protocol=17 ip_protocol=6 ale_user_id=O:SYG:SYD:(A;;CC;;;SY)(A;;CC;;;NS)
ale_auth_connect_v6 permit w11 "permit agent [2001:db8::10]:443 out" ale_app_id=\device\harddiskvolume3\program files\securityiq\securityiq-agent.exe ale_user_id=O:SYG:SYD:(A;;CC;;;SY) ip_remote_address=2001:db8::10/128 ip_remote_port=443 ip_protocol=6
ale_auth_connect_v6 permit w12 "permit host 2001:db8::/64 out" ip_remote_address=2001:db8::/64 ale_app_id=\device\harddiskvolume3\program files\securityiq\securityiq-agent.exe ale_user_id=O:SYG:SYD:(A;;CC;;;SY)
ale_auth_recv_accept_v6 block w0 "block all in"
ale_auth_recv_accept_v6 permit w15 "permit loopback in" flags=0x1
ale_auth_recv_accept_v6 permit w14 "permit dhcpv6 in" ip_protocol=17 ip_local_port=546 ip_remote_port=547 ale_user_id=O:SYG:SYD:(A;;CC;;;SY)(A;;CC;;;LS)(A;;CC;;;NS)
ale_auth_recv_accept_v6 permit w14 "permit ndp in" ip_protocol=58 ip_local_port=134 ip_local_port=135 ip_local_port=136 ip_local_port=137
`
