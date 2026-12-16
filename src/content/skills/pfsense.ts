import type { Skill } from '../types';

// Core skills of the pfSense lesson. Uses the lesson's example network (pfSense CE 2.7.2):
// WAN vtnet0 192.168.1.50/24 (gateway 192.168.1.1); LAN vtnet1 10.0.10.1/24 (admin PC 10.0.10.25);
// OPT1 "DEV" vtnet1.30 10.0.30.1/24 (dev01 10.0.30.25); OPT2 "SERVERS" vtnet2 10.0.20.1/24 (srv01 10.0.20.10).

const EXAMPLE_NET = 'Example network: WAN vtnet0 192.168.1.50/24 | LAN vtnet1 10.0.10.1/24 | DEV (OPT1) vtnet1.30 10.0.30.1/24 | SERVERS (OPT2) vtnet2 10.0.20.1/24';

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'pfsense-ingress-rules',
    title: 'Choose the interface tab and position for a pfSense rule',
    why: 'Most "the rule doesn\'t work" tickets on pfSense are a correct rule on the wrong tab or below a broader rule. Getting the tab and the order right is the first thing every change needs.',
    teach: `
pfSense filters a connection on the interface where its **first packet enters** the firewall. That's the **ingress** interface, and each interface has its own tab under Firewall > Rules.

1. **Find where the connection starts.** The client's network is the ingress interface. dev01 (DEV) connecting to srv01 (SERVERS) is filtered on the **DEV** tab, not on SERVERS.
2. **Ignore the replies.** A pass creates a **state**, and replies match the state, not the rules. You never write rules for return traffic.
3. **Work out the order.** Floating rules are checked first, then interface groups, then the interface's own rules. Each list is read **top to bottom, and the first match wins** (for floating rules, only those with Quick ticked act on first match).
4. **Put narrow rules above broad ones.** A block for one destination must sit above a pass to any, or the pass matches first and the block never acts. An exception to that block (a pass for one server) goes above the block.
5. **Know what an interface starts with.** If nothing matches, the logged **default deny** drops the packet. A newly assigned OPT interface has **no rules at all**. LAN starts with the anti-lockout rule and **Default allow LAN to any**.
6. **Apply Changes.** The ruleset is reloaded in one step, but connections that already have a state keep flowing until the state is killed or expires.

A quick check for any proposed rule: "Would the first packet of this connection arrive on this interface?" If not, the rule is on the wrong tab.
`,
    example: {
      problem: 'DEV clients (10.0.30.0/24) must reach HTTPS on srv01 (10.0.20.10) but nothing else on SERVERS, and they must still reach the Internet. Which tab, which rules, in which order?',
      steps: [
        'The connections start on DEV, so the rules go on the **DEV** tab. Nothing is needed on SERVERS for the replies.',
        'Rule 1: Pass, TCP, source DEV subnets, destination 10.0.20.10 port 443. It is the exception, so it goes first.',
        'Rule 2: Block, source DEV subnets, destination SERVERS subnets. It catches everything else towards the servers.',
        'Rule 3: Pass, source DEV subnets, destination any. It allows the Internet, and it is safe at the bottom because the block above has already taken the server traffic.',
        'Apply Changes, then test from dev01: HTTPS to srv01 works, SSH to srv01 hits the block, the Internet works.',
      ],
      answer: 'On the DEV tab, top to bottom: pass to 10.0.20.10:443, block to SERVERS subnets, pass to any.',
    },
    drills: [
      {
        id: 'pfsense-ingress-rules-d1', kind: 'text', level: 'beginner', concepts: ['pfsense.rules', 'fw.path'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/internals'],
        prompt: 'srv01 (on SERVERS) must send syslog to a collector on LAN. On which interface\'s tab does the pass rule go? Give the interface name.',
        exhibit: EXAMPLE_NET,
        accept: ['SERVERS', 'OPT2', 'the SERVERS tab', 'the OPT2 tab', 'SERVERS (OPT2)'], placeholder: 'interface',
        explanation: 'srv01 starts the connection, so its first packet enters pfSense on SERVERS (OPT2). The rule goes on that tab; the collector\'s replies match the state.',
      },
      {
        id: 'pfsense-ingress-rules-d2', kind: 'single', level: 'beginner', concepts: ['pfsense.rules', 'fw.stateful'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/internals'],
        prompt: 'A pass rule on DEV lets dev01 open SSH to srv01. Do you also need a rule on the SERVERS tab for srv01\'s replies?',
        options: [
          { text: 'No: the pass created a state, and the replies match the state', correct: true },
          { text: 'Yes: every direction needs its own pass rule', misconception: 'pfSense is stateful. Rules decide new connections; replies follow the state they created.' },
          { text: 'Yes, unless the SERVERS tab has a pass any rule', misconception: 'The SERVERS rules are only consulted for connections that start on SERVERS. Replies never reach them.' },
        ],
        explanation: 'Writing rules for return traffic is never needed on pfSense, and is a sign the rule is on the wrong tab.',
      },
      {
        id: 'pfsense-ingress-rules-d3', kind: 'order', level: 'intermediate', concepts: ['pfsense.rules'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/internals'],
        prompt: 'Put these DEV rules in the order that lets DEV use DNS on the firewall (10.0.30.1), keeps DEV out of every private network, and allows everything else (the Internet).',
        items: [
          'Pass TCP/UDP from DEV subnets to This Firewall port 53',
          'Block from DEV subnets to the RFC 1918 networks (10/8, 172.16/12, 192.168/16)',
          'Pass from DEV subnets to any',
        ],
        explanation: 'First match wins. The firewall\'s own address 10.0.30.1 is inside 10/8, so the DNS pass must sit above the private-network block or the block would catch the queries. The block must be above the broad pass, and the broad pass goes last.',
      },
      {
        id: 'pfsense-ingress-rules-d4', kind: 'single', level: 'intermediate', concepts: ['pfsense.rules', 'fw.path'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/internals'],
        prompt: 'You want the office LAN (10.0.10.0/24) to stop reaching DEV. You add "Block, source LAN subnets, destination DEV subnets" at the top of the **DEV** tab and apply. Office PCs can still reach dev01. Why?',
        options: [
          { text: 'Their connections enter pfSense on LAN, where Default allow LAN to any passes them. The block belongs on the LAN tab, above that rule', correct: true },
          { text: 'The rule needs a reboot to take effect', misconception: 'Apply Changes reloads the ruleset at once. The rule is never consulted for this traffic.' },
          { text: 'Block rules only work on WAN', misconception: 'Block rules work on any interface. They only act on traffic entering that interface.' },
          { text: 'DEV rules only apply to IPv6', misconception: 'The rule\'s IP version is set per rule. The problem is the tab, not the protocol.' },
        ],
        explanation: 'Rules are evaluated on the ingress interface. Traffic from LAN never enters through DEV, so a DEV rule cannot see it.',
      },
    ],
  },
  {
    id: 'pfsense-read-filterlog',
    title: 'Read a pfSense firewall log line',
    why: 'The log is your proof of which interface and which rule handled a packet. Reading it correctly sends you straight to the right tab instead of to a guess.',
    teach: `
Status > System Logs > Firewall shows blocked packets (and passes from rules with Log ticked). Underneath is \`/var/log/filter.log\`, one comma-separated line per packet. You only need a few fields, and they're always in the same order:

\`rule, sub-rule, anchor, **tracker**, **interface**, reason, **action**, **direction**, IP version, ...\`, then after the IP header fields: \`protocol number, **protocol**, length, **source**, **destination**, **source port**, **destination port**, data length\`, and for TCP the **flags**.

Read a line in this order:

1. **Action and direction**: \`block,in\` means it was blocked as it entered pfSense.
2. **Interface**: the physical name. Translate it to the logical one, because that's the tab you edit: in the example network \`vtnet1.30\` is DEV, \`vtnet2\` is SERVERS, \`vtnet0\` is WAN.
3. **Tracker**: \`1000000103\` is the **Default deny rule IPv4**. It means no pass rule matched on that interface. Any other tracker belongs to a specific rule, and the GUI view shows its description.
4. **Who to whom**: source address and port, then destination address and port. The destination port names the service (53 DNS, 443 HTTPS, 22 SSH).
5. **TCP flags**: \`S\` is a SYN, a new connection attempt, which is what rules decide on.

One more check: does the source belong to the interface it arrived on? A DEV address arriving on LAN's interface means the client is not in the VLAN you think.
`,
    example: {
      problem: 'srv01 cannot send syslog over TCP to 10.0.10.40. filter.log shows:\n```\nOct 21 10:02:44 pfSense filterlog[40312]: 5,,,1000000103,vtnet2,match,block,in,4,0x0,,64,22817,0,DF,6,tcp,60,10.0.20.10,10.0.10.40,40180,514,0,S,1201744321,,64240,,mss;sackOK;TS;nop;wscale\n```\nWhat happened and what do you change?',
      steps: [
        'Action and direction: `block,in`, so pfSense blocked it on arrival.',
        'Interface `vtnet2` is SERVERS in the example network, so that is the tab to look at.',
        'Tracker 1000000103 is the default deny: no pass rule on SERVERS matched.',
        'Source 10.0.20.10 port 40180, destination 10.0.10.40 port 514, flags S: srv01 opening a new connection to syslog.',
      ],
      answer: 'A new TCP connection from srv01 to 10.0.10.40:514 hit the default deny on SERVERS. Add a pass rule on the SERVERS tab for TCP 514 to 10.0.10.40.',
    },
    drills: [
      {
        id: 'pfsense-read-filterlog-d1', kind: 'text', level: 'beginner', concepts: ['pfsense.rules'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/internals'],
        prompt: 'What is the destination port of the blocked packet in this filter.log line?',
        exhibit: 'Oct 21 10:11:05 pfSense filterlog[40312]: 5,,,1000000103,vtnet1.30,match,block,in,4,0x0,,64,4410,0,none,17,udp,73,10.0.30.25,10.0.30.1,40122,53,53',
        accept: ['53'], placeholder: 'port',
        explanation: 'After the protocol (17, udp) come the length 73, source 10.0.30.25, destination 10.0.30.1, source port 40122 and destination port 53. The last 53 is the UDP data length.',
      },
      {
        id: 'pfsense-read-filterlog-d2', kind: 'text', level: 'beginner', concepts: ['pfsense.rules', 'net.vlan'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/internals'],
        prompt: 'Same line. On which interface\'s rules tab do you fix it? Give the logical interface name.',
        exhibit: EXAMPLE_NET + '\nOct 21 10:11:05 pfSense filterlog[40312]: 5,,,1000000103,vtnet1.30,match,block,in,4,0x0,,64,4410,0,none,17,udp,73,10.0.30.25,10.0.30.1,40122,53,53',
        accept: ['DEV', 'OPT1', 'DEV (OPT1)', 'OPT1 (DEV)', 'the DEV tab', 'the OPT1 tab'], placeholder: 'interface',
        explanation: 'vtnet1.30 is VLAN 30 on vtnet1, assigned as OPT1 with the description DEV. The packet entered there, so the rule belongs on that tab.',
      },
      {
        id: 'pfsense-read-filterlog-d3', kind: 'single', level: 'intermediate', concepts: ['pfsense.rules', 'dns.resolution'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/troubleshoot'],
        prompt: 'Same line: dev01 asks the firewall (10.0.30.1) for DNS and is blocked by the default deny on DEV. What is the right fix?',
        options: [
          { text: 'On the DEV tab, add a pass rule for TCP/UDP from DEV subnets to This Firewall, port 53', correct: true },
          { text: 'Add an access list entry for 10.0.30.0/24 in the DNS Resolver', misconception: 'unbound never received the query: the filter dropped it. An access list problem shows up as a REFUSED answer, not as a filter log entry.' },
          { text: 'Add the pass rule on the LAN tab', misconception: 'The query entered on vtnet1.30 (DEV). LAN rules never see it.' },
          { text: 'Disable the default deny rule', misconception: 'That would pass everything not otherwise blocked. Add the one rule that is missing.' },
        ],
        explanation: 'A new OPT interface has no rules, so even DNS to the firewall\'s own address is blocked. Only DHCP works without a rule, because the DHCP server adds its own.',
      },
      {
        id: 'pfsense-read-filterlog-d4', kind: 'single', level: 'advanced', concepts: ['pfsense.rules', 'fw.stateful'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/troubleshoot'],
        prompt: 'The firewall log fills with lines like the one below. There is no port forward for 3389. What should you do?',
        exhibit: EXAMPLE_NET + '\nOct 21 10:20:31 pfSense filterlog[40312]: 5,,,1000000103,vtnet0,match,block,in,4,0x0,,117,30211,0,none,6,tcp,44,203.0.113.77,192.168.1.50,48211,3389,0,S,2203941210,,1024,,mss',
        options: [
          { text: 'Nothing on the rules: an outside host tried to open RDP on the WAN address, and the default deny dropped it as intended', correct: true },
          { text: 'Add a WAN pass rule for TCP 3389 so the errors stop', misconception: 'That would expose whatever answers on 3389. The log shows the firewall doing its job against an unsolicited connection.' },
          { text: 'Fix outbound NAT, because WAN traffic is being blocked', misconception: 'The packet came in (direction in) from outside to the WAN address. Outbound NAT only concerns traffic leaving WAN.' },
          { text: 'Add a pass rule on LAN', misconception: 'The packet entered on vtnet0 (WAN). LAN rules never see it.' },
        ],
        explanation: 'Interface vtnet0 (WAN), block in, default deny tracker, a new connection (S) from a public address to port 3389 with no forward: that is scanning noise. If it floods the log, change logging, not the rules.',
      },
    ],
  },
  {
    id: 'pfsense-outbound-nat',
    title: 'Predict whether outbound NAT translates a subnet',
    why: 'When an internal network reaches other internal networks but not the Internet, outbound NAT is the usual cause. Predicting the mapping from the mode tells you whether to look there.',
    teach: `
**Outbound NAT** rewrites the source address of traffic leaving a **WAN-type** interface (one with a gateway set), so that replies come back to pfSense. Its behaviour depends on the mode at Firewall > NAT > Outbound:

| Mode | What gets translated |
|---|---|
| Automatic | Every internal subnet, with mappings pfSense generates |
| Hybrid | Your manual mappings first, then the automatic ones |
| Manual | **Only** the mappings in the list. Subnets added later are not added for you |
| Disabled | Nothing (for routed public networks) |

To predict what happens to a connection:

1. **Read the mode.**
2. **Find a mapping** whose interface is the one the traffic leaves by (WAN) and whose source covers the client. In Automatic and Hybrid, every local subnet has one. In Manual, look for it in the list.
3. **No mapping** means the packet leaves with its private source address. The upstream router either drops it or can't send the reply back, so the client times out.
4. **Prove it with a capture on WAN.** A source of 192.168.1.50 (the WAN address) means NAT worked. A source of 10.0.30.25 means no mapping matched.
5. **Read the state.** \`pfctl -ss\` shows NAT as \`192.168.1.50:18322 (10.0.30.100:41862) -> 93.184.215.14:443\`: the translated source first, the original in brackets.

A related trap: setting an **upstream gateway** on an internal interface makes pfSense treat it as a WAN, so leave it at None on internal interfaces.
`,
    example: {
      problem: 'A new VLAN 40 (10.0.40.0/24) can reach srv01 but not the Internet. Its rules pass to any. Outbound NAT is in Manual mode with mappings for 10.0.10.0/24 and 10.0.30.0/24 only. What is wrong and what do you add?',
      steps: [
        'Reaching srv01 works, so the VLAN, the client\'s gateway and the rules are fine. Only traffic leaving WAN fails.',
        'Manual mode translates only the listed sources, and 10.0.40.0/24 is not listed.',
        'So packets leave WAN with source 10.0.40.x. A capture on vtnet0 would show that private source.',
        'Add a mapping: Interface WAN, Source 10.0.40.0/24, Translation Interface address. Save and apply, then the capture shows 192.168.1.50.',
      ],
      answer: 'Manual outbound NAT has no mapping for 10.0.40.0/24. Add one (WAN, source 10.0.40.0/24, translation Interface address), or switch to Hybrid.',
    },
    drills: [
      {
        id: 'pfsense-outbound-nat-d1', kind: 'single', level: 'beginner', concepts: ['pfsense.nat'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/internals'],
        prompt: 'Outbound NAT is in **Automatic** mode. You add a new interface with 10.0.40.0/24. Does its traffic to the Internet get translated?',
        options: [
          { text: 'Yes: automatic mode generates mappings for every internal subnet', correct: true },
          { text: 'No: you must add a mapping by hand', misconception: 'That is only true in Manual mode.' },
          { text: 'Only after a reboot', misconception: 'The mappings are regenerated when the interface is applied. No reboot is needed.' },
        ],
        explanation: 'Automatic (and Hybrid) cover new subnets as soon as their interface exists. Manual is the mode where new subnets are forgotten.',
      },
      {
        id: 'pfsense-outbound-nat-d2', kind: 'text', level: 'intermediate', concepts: ['pfsense.nat', 'net.nat'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/internals'],
        prompt: 'With automatic outbound NAT, dev01 (10.0.30.25) opens a connection to a server on the Internet. Which source address does the packet carry when it leaves pfSense\'s WAN interface?',
        exhibit: EXAMPLE_NET,
        accept: ['192.168.1.50'], placeholder: 'a.b.c.d',
        explanation: 'Outbound NAT replaces the source with the WAN interface address, 192.168.1.50, so the upstream network can send replies back to pfSense.',
      },
      {
        id: 'pfsense-outbound-nat-d3', kind: 'single', level: 'intermediate', concepts: ['pfsense.nat'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/deploy'],
        prompt: 'In Manual mode you need a mapping for 10.0.40.0/24 (on OPT3) to reach the Internet. Which mapping is right?',
        options: [
          { text: 'Interface WAN, Source 10.0.40.0/24, Translation Interface address', correct: true },
          { text: 'Interface OPT3, Source 10.0.40.0/24, Translation Interface address', misconception: 'The interface of a mapping is the one traffic leaves by. Translating on OPT3 would rewrite traffic going into VLAN 40, not out to the Internet.' },
          { text: 'Interface WAN, Source 192.168.1.0/24, Translation Interface address', misconception: 'That is the WAN network itself. The source must be the internal subnet you want to translate.' },
          { text: 'Interface WAN, Source 10.0.40.0/24, Translation 10.0.40.1', misconception: 'The translation must be an address the upstream network can reply to: the WAN address, not the internal gateway.' },
        ],
        explanation: 'Outbound NAT acts on the egress interface: traffic from the internal source leaving WAN gets the WAN address.',
      },
      {
        id: 'pfsense-outbound-nat-d4', kind: 'single', level: 'advanced', concepts: ['pfsense.nat', 'fw.stateful'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/deploy'],
        prompt: 'What does this `pfctl -ss` line show?',
        exhibit: 'all tcp 192.168.1.50:18322 (10.0.30.100:41862) -> 93.184.215.14:443       ESTABLISHED:ESTABLISHED',
        options: [
          { text: 'An established HTTPS connection from 10.0.30.100 port 41862, translated to 192.168.1.50 port 18322', correct: true },
          { text: 'A port forward from 192.168.1.50:18322 to the internal host 10.0.30.100', misconception: 'The connection goes to 93.184.215.14:443, an outside server, so the inside client started it. The brackets hold the original source, not a forward target.' },
          { text: 'A connection that is not translated, because 10.0.30.100 is shown', misconception: 'The address in brackets is the original; the one before it is what the outside sees, so outbound NAT did translate it.' },
        ],
        explanation: 'For outbound NAT, pfctl shows the translated source, then the original source in brackets, then the destination. ESTABLISHED on both sides means the handshake completed.',
      },
    ],
  },
  {
    id: 'pfsense-port-forward',
    title: 'Check every piece a port forward needs',
    why: 'A port forward has several independent parts, and any one of them missing gives the same timeout. Checking them in the order the packet meets them finds the missing piece quickly.',
    teach: `
Follow an inbound connection through pfSense to see what each part does:

1. **It arrives on WAN** addressed to the WAN address and the public port.
2. **The port forward (rdr) rewrites the destination** to the internal host and port. This happens **before** filtering.
3. **The WAN rules are evaluated against the rewritten packet.** So the pass rule must match the **internal** address and port, not the public ones. "Add associated filter rule" creates exactly that rule. With association **None**, no rule passes it and the default deny drops it.
4. **The automatic WAN block rules come first.** "Block private networks and loopback addresses" drops sources in 10/8, 172.16/12 and 192.168/16. A test from a private upstream network (a lab WAN like 192.168.1.0/24) fails while the Internet works.
5. **The packet goes to the server**, and a state is created.
6. **The server must reply through pfSense.** Its default gateway must be pfSense, so the reply meets the state that translates it back. If the reply leaves by another router, the client never gets a matching answer.
7. **Internal clients using the public address** need NAT reflection (off by default) or, better, split DNS: a DNS Resolver host override that gives them the internal address.

When it fails, capture on the server's interface (Diagnostics > Packet Capture). Nothing arrives: steps 2 to 4. Requests arrive but no replies come back through pfSense: step 6.
`,
    example: {
      problem: 'A port forward sends WAN TCP 8443 to srv01 10.0.20.10:443, with Filter rule association "None". From the Internet, connections time out. A capture on SERVERS (vtnet2) shows nothing. What is missing?',
      steps: [
        'Nothing reaches vtnet2, so the packet stops inside pfSense, before it is forwarded.',
        'The rdr has rewritten the destination to 10.0.20.10:443, and then the WAN rules are checked.',
        'With association None there is no WAN pass rule for 10.0.20.10:443, so the default deny drops it. The firewall log would show it on WAN.',
        'Edit the forward and choose "Add associated filter rule" (or add a WAN pass rule to 10.0.20.10 port 443). Apply and test again.',
      ],
      answer: 'The WAN pass rule is missing. Add the associated filter rule, which matches the internal target 10.0.20.10:443.',
    },
    drills: [
      {
        id: 'pfsense-port-forward-d1', kind: 'text', level: 'beginner', concepts: ['pfsense.nat'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/internals'],
        prompt: 'A port forward sends WAN TCP 2222 to srv01 10.0.20.10 port 22. Which destination port must the WAN pass rule match?',
        accept: ['22'], placeholder: 'port',
        explanation: 'The rdr rewrites the destination to 10.0.20.10:22 before the filter runs, so the pass rule must match port 22 on 10.0.20.10, not 2222.',
      },
      {
        id: 'pfsense-port-forward-d2', kind: 'single', level: 'intermediate', concepts: ['pfsense.nat', 'net.routing'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/troubleshoot'],
        prompt: 'A forward WAN 443 → 10.0.20.10:443 has its associated rule. A capture on SERVERS shows SYNs from 198.51.100.7 arriving at srv01, and no replies coming back through pfSense. srv01\'s default gateway is 10.0.20.254, another router. What is the fix?',
        options: [
          { text: 'Make pfSense (10.0.20.1) srv01\'s gateway, so its replies pass the state that translates them back', correct: true },
          { text: 'Enable NAT reflection', misconception: 'Reflection is for internal clients using the public address. This client is on the Internet.' },
          { text: 'Untick Block private networks on WAN', misconception: '198.51.100.7 is a public address, and the SYNs already reach srv01, so nothing on WAN blocked them.' },
          { text: 'Change the association to None', misconception: 'That removes the pass rule, and nothing would reach srv01 any more.' },
        ],
        explanation: 'srv01 sends its SYN-ACK to 10.0.20.254, which knows nothing about the translation. Replies must go back through the firewall that holds the state.',
      },
      {
        id: 'pfsense-port-forward-d3', kind: 'single', level: 'intermediate', concepts: ['pfsense.nat', 'dns.resolution'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/internals'],
        prompt: 'portal.corp.lab resolves to pfSense\'s public address, where a port forward reaches the web server. It works from the Internet, but the admin PC on LAN times out using the same name. Which change is the usual clean fix?',
        options: [
          { text: 'A DNS Resolver host override that gives internal clients the server\'s internal address (split DNS)', correct: true },
          { text: 'Add a second port forward on LAN', misconception: 'Clients would still hairpin through the firewall\'s public address. Giving them the internal address avoids NAT altogether.' },
          { text: 'Disable the anti-lockout rule', misconception: 'Anti-lockout concerns the webGUI and SSH on the LAN address, not port forwards.' },
          { text: 'Put Outbound NAT in Manual mode', misconception: 'Outbound NAT is not the problem: internal clients are hitting the WAN address, and reflection is off by default.' },
        ],
        explanation: 'NAT reflection is disabled by default. Split DNS keeps internal traffic internal: clients connect straight to the server.',
      },
      {
        id: 'pfsense-port-forward-d4', kind: 'order', level: 'advanced', concepts: ['pfsense.nat', 'fw.stateful'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/internals'],
        prompt: 'Put the steps of an inbound connection through a port forward (WAN 443 → 10.0.20.10:443) in order.',
        items: [
          'The SYN arrives on WAN addressed to the WAN address, port 443',
          'The rdr rewrites the destination to 10.0.20.10:443',
          'The WAN rules are checked against 10.0.20.10:443',
          'A state is created and the SYN is sent out on SERVERS',
          'srv01 replies to its gateway, pfSense',
          'The state rewrites the reply\'s source back to the WAN address',
        ],
        explanation: 'Translation comes before filtering, which is why the rule matches the internal target. Replies return through the same firewall and are translated back by the state.',
      },
    ],
  },
  {
    id: 'pfsense-apply-and-states',
    title: 'Pick the smallest action that applies a change, and deal with existing states',
    why: 'A firewall carries everyone\'s traffic. Choosing a targeted action instead of a reset or a reboot keeps a fix from becoming an outage.',
    teach: `
Each part of pfSense is applied by its own action. Choose the smallest one that covers your change:

| You changed | Action |
|---|---|
| Rules, aliases, NAT | **Apply Changes** (a filter reload; existing states are kept) |
| A service (DNS Resolver, DHCP, a VPN) | **Restart that service** (it also clears its runtime data, such as the DNS cache) |
| An interface's address or VLAN | **Apply** on that interface |
| Nothing in the config, but a host keeps an old connection | **Kill that host's states** |
| Hardware, kernel tunables | **Reboot**, in a maintenance window |

Why states matter: rules only decide **new** connections. A connection that already has a state keeps flowing after you add a block rule. So:

1. After blocking a host, look for its states: Diagnostics > States filtered by its address, or \`pfctl -ss | grep 10.0.30.25\`.
2. Kill only that host's states: the X in the GUI, or \`pfctl -k 10.0.30.25\`. Its next packet is then checked against the rules.
3. Avoid **Reset States**: it flushes the whole table and drops every connection through the firewall, yours included.

If a change locks you out of the GUI, the console is your way back: option 8 (shell) and \`easyrule pass lan tcp 10.0.10.25 10.0.10.1 443\`, or option 15 to restore the previous configuration. \`pfctl -d\` also works, but it stops **all** filtering and NAT, so use it only for the minute it takes to fix the rule, then \`pfctl -e\`.
`,
    example: {
      problem: 'You add a block rule on DEV for dev01 (10.0.30.25) to srv01 port 22 and click Apply Changes. dev01\'s SSH session to srv01 keeps working. Is the rule wrong?',
      steps: [
        'Rules decide new connections only. The SSH session existed before the rule, so it matches a state, not the rules.',
        '`pfctl -ss | grep 10.0.30.25` shows `all tcp 10.0.30.25:51514 -> 10.0.20.10:22 ESTABLISHED:ESTABLISHED`.',
        'Kill only dev01\'s states: `pfctl -k 10.0.30.25` (or Diagnostics > States, filter, X).',
        'The session drops. A new `ssh srv01` from dev01 now hits the block rule, which proves the rule is right.',
      ],
      answer: 'The rule is fine; the old state kept the session alive. Kill dev01\'s states with `pfctl -k 10.0.30.25`, not Reset States.',
    },
    drills: [
      {
        id: 'pfsense-apply-and-states-d1', kind: 'text', level: 'intermediate', concepts: ['fw.stateful', 'pfsense.rules'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/internals'],
        prompt: 'From the pfSense shell, type the command that kills all states from host 10.0.30.25 and nothing else.',
        accept: ['pfctl -k 10.0.30.25', /^pfctl\s+-k\s+10\.0\.30\.25$/], placeholder: 'command',
        // -K (capital) flushes source-tracking nodes, a different action: compare case exactly.
        caseSensitive: true,
        explanation: '`pfctl -k HOST` kills the states originating from that host. Its next packets are evaluated against the current rules.',
      },
      {
        id: 'pfsense-apply-and-states-d2', kind: 'single', level: 'beginner', concepts: ['ops.recovery', 'pfsense.nat'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/internals'],
        prompt: 'You changed the target port of a port forward. What is the smallest action that applies it?',
        options: [
          { text: 'Apply Changes (a filter reload)', correct: true },
          { text: 'Reboot the firewall', misconception: 'NAT is part of the ruleset, which is reloaded in one step by Apply Changes. A reboot interrupts everything for no reason.' },
          { text: 'Restart the DNS Resolver', misconception: 'The DNS Resolver has nothing to do with NAT rules.' },
          { text: 'Reset States', misconception: 'Resetting states drops every connection; it does not load the new NAT rule.' },
        ],
        explanation: 'Rules, aliases and NAT are all compiled into one ruleset, and Apply Changes reloads it while keeping existing states.',
      },
      {
        id: 'pfsense-apply-and-states-d3', kind: 'multi', level: 'intermediate', concepts: ['fw.stateful', 'ops.recovery'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/operate'],
        prompt: 'Which of these leave the existing connections through pfSense running? Select all that apply.',
        options: [
          { text: 'Apply Changes after editing a rule', correct: true },
          { text: 'Restarting the DNS Resolver service', correct: true },
          { text: 'Diagnostics > States > Reset States', misconception: 'It flushes the whole state table, so every connection through the firewall is dropped.' },
          { text: 'Rebooting the firewall', misconception: 'A reboot loses all states and stops forwarding while the firewall is down.' },
        ],
        explanation: 'A filter reload keeps states, and restarting unbound only clears its DNS cache. Reset States and reboots drop everything.',
      },
      {
        id: 'pfsense-apply-and-states-d4', kind: 'single', level: 'advanced', concepts: ['ops.recovery', 'pfsense.nat'], learn: ['lesson/pfsense/skills', 'lesson/pfsense/operate'],
        prompt: 'You are locked out of the webGUI after a rule change, and you are at the console. Why is `pfctl -d` only a stopgap for the minute it takes to fix the rule?',
        options: [
          { text: 'It turns off all filtering and NAT: every port behind the firewall is exposed and internal clients lose NATed Internet access', correct: true },
          { text: 'It deletes config.xml', misconception: 'pfctl -d only disables pf in the running kernel. The configuration file is untouched.' },
          { text: 'It reboots the firewall', misconception: 'It takes effect at once without a reboot; pfctl -e turns pf back on.' },
          { text: 'It only disables the anti-lockout rule', misconception: 'It disables pf as a whole, not one rule.' },
        ],
        explanation: 'Use it, fix the rule in the GUI, then `pfctl -e` or reload the filter. easyrule or restoring the previous configuration (option 15) are narrower ways back.',
      },
    ],
  },
];
