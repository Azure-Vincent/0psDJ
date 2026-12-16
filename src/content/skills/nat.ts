import type { Skill } from '../types';

// Core skills of the NAT lesson. Lab: rtr01 eth0 10.0.10.1 (office), eth1 10.0.20.1 (servers),
// eth2 203.0.113.2 (the stand-in Internet); ext01 203.0.113.80; srv01 10.0.20.10.
// rtr01's table ip nat: oifname "eth2" masquerade; iifname "eth2" tcp dport 80 dnat to 10.0.20.10:80.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'nat-classify-addresses',
    title: 'Recognise private and special IPv4 addresses',
    why: 'Whether an address is private decides whether it needs NAT to reach the Internet, and spotting one in the wrong place (a capture on the uplink, a client\'s settings) is often the whole diagnosis.',
    teach: `
Learn these ranges by heart, with the reason each exists:
- **Private (RFC 1918)**: 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16. Anyone may use them inside a network, which is exactly why Internet routers won't deliver packets **to** them. A host with one of these needs NAT (or a proxy) to reach the Internet.
- **Link-local**: 169.254.0.0/16. A host gives itself one when DHCP fails. It works only on its own segment and is never routed.
- **Loopback**: 127.0.0.0/8. Never leaves the machine.
- **Documentation**: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24. Reserved for examples. The lab uses 203.0.113.0/24 as its stand-in for public addresses.

The tricky one is **172.16.0.0/12**. A /12 ends in the second octet: 32 − 12 = 20 host bits, which is 16 values of the second octet (2⁴). So it runs from 172.16.0.0 to **172.31.255.255**. 172.15.x.x and 172.32.x.x are outside it, and they're ordinary public addresses.

To classify an address:
1. Check the first octet: 10, 127, 169, 172, 192, 198 and 203 are the ones to look at closer.
2. For 172, check that the second octet is between 16 and 31.
3. For 192, check for 168 (private) or 0.2 (documentation).
4. Anything that matches none of the special ranges is treated as public.

Why does this matter on a router? A packet that leaves the Internet-facing interface with a private source can never be answered: the reply would be addressed to a network nobody on the Internet routes to.
`,
    example: {
      problem: 'Classify 172.31.4.9, 172.32.4.9, 192.168.50.7, 169.254.10.20 and 10.255.0.1. Which of them need NAT to reach a web server on the Internet?',
      steps: [
        '172.31.4.9: second octet 31 is within 16–31, so it is **private** (172.16.0.0/12). It needs NAT.',
        '172.32.4.9: second octet 32 is past 31, so it is outside the /12: an ordinary **public** address. No NAT needed.',
        '192.168.50.7: in 192.168.0.0/16, **private**. It needs NAT.',
        '169.254.10.20: **link-local**. It is never routed at all, so NAT does not help: this host\'s DHCP failed and that is the real problem.',
        '10.255.0.1: in 10.0.0.0/8, which covers every address starting with 10, **private**. It needs NAT.',
      ],
      answer: '172.31.4.9, 192.168.50.7 and 10.255.0.1 need NAT; 172.32.4.9 is public; 169.254.10.20 is link-local and needs working DHCP, not NAT.',
    },
    drills: [
      {
        id: 'nat-classify-addresses-d1', kind: 'text', level: 'beginner', concepts: ['net.nat', 'net.cidr'], learn: ['lesson/nat/skills', 'lesson/nat/what'],
        prompt: 'What is the **last** address of the private range 172.16.0.0/12?',
        accept: ['172.31.255.255'], placeholder: 'a.b.c.d',
        explanation: 'A /12 leaves 20 host bits, which spans 16 values of the second octet: 16 to 31. The last address is 172.31.255.255.',
      },
      {
        id: 'nat-classify-addresses-d2', kind: 'multi', level: 'beginner', concepts: ['net.nat'], learn: ['lesson/nat/skills', 'lesson/nat/what'],
        prompt: 'A router\'s uplink capture shows these source addresses. Which of them are **RFC 1918 private** and so prove that source NAT was not applied? Select all that apply.',
        options: [
          { text: '10.200.1.1', correct: true },
          { text: '192.168.1.20', correct: true },
          { text: '172.15.0.1', misconception: '172.16.0.0/12 starts at 172.16. 172.15.0.1 is outside it, so it is a public address.' },
          { text: '198.51.100.9', misconception: 'That is a documentation range (RFC 5737), not RFC 1918.' },
        ],
        explanation: 'Only 10.0.0.0/8, 172.16.0.0/12 (172.16–172.31) and 192.168.0.0/16 are RFC 1918. A source from those ranges on the uplink means masquerade did not translate it.',
      },
      {
        id: 'nat-classify-addresses-d3', kind: 'single', level: 'intermediate', concepts: ['net.nat', 'net.dhcp'], learn: ['lesson/nat/skills', 'lesson/nat/what'],
        prompt: 'A laptop behind rtr01 has the address 169.254.12.7 and cannot reach the Internet. rtr01 masquerades everything leaving eth2. What is the problem?',
        options: [
          { text: 'The laptop got no DHCP lease; a link-local address is never routed, so it never reaches the router\'s NAT', correct: true },
          { text: 'Masquerade does not support 169.254.0.0/16, so add an snat rule', misconception: 'The address type is the symptom, not a NAT limitation. A link-local host has no gateway and is not routed at all.' },
          { text: '169.254.0.0/16 is an RFC 1918 range that needs a special NAT rule', misconception: '169.254.0.0/16 is link-local, not RFC 1918. It is what a client picks when DHCP fails.' },
        ],
        explanation: '169.254.x.x means DHCP failed. Fix DHCP; once the laptop has a real address and gateway, the existing masquerade rule handles it.',
      },
      {
        id: 'nat-classify-addresses-d4', kind: 'single', level: 'intermediate', concepts: ['net.nat', 'net.routing'], learn: ['lesson/nat/skills', 'lesson/nat/what'],
        prompt: 'ext01 (203.0.113.80) tries to open a connection straight to 10.0.10.25. What happens?',
        options: [
          { text: 'It fails: ext01 has no route to the private network, and nothing on rtr01 forwards that connection in', correct: true },
          { text: 'rtr01 masquerades it and delivers it to ws01', misconception: 'Masquerade is source NAT for connections that leave through eth2. It does nothing for connections that start outside.' },
          { text: 'It works, because 10.0.10.25 is in the same range as 203.0.113.80', misconception: '10.0.0.0/8 and 203.0.113.0/24 are unrelated ranges, and private addresses are not routed outside.' },
        ],
        explanation: 'Private addresses are reachable from outside only through destination NAT (port forwarding) on the router.',
      },
    ],
  },
  {
    id: 'nat-write-rules',
    title: 'Choose and write the NAT rule for a requirement',
    why: 'Every NAT task starts with the same decision: which direction, which kind, which chain. Getting it right on the first attempt avoids rules that load but never match.',
    teach: `
Ask one question first: **where does the connection start?**
- Inside, going out (staff browsing, servers fetching updates): **source NAT**. The router replaces the private source with its public address.
  - The uplink address is **dynamic** (DHCP, PPPoE): \`masquerade\`. It looks up the interface address for each new connection.
  - The uplink address is **fixed**: \`snat to 203.0.113.2\`, slightly less work per connection.
- Outside, coming in (publishing a server): **destination NAT**, also called port forwarding. The router replaces the public destination with an inside address and, optionally, port.

Then put the rule in the right chain. In nftables both live in a table of their own (\`table ip nat\`), in chains of **type nat**:
1. DNAT goes in a chain with \`type nat hook prerouting priority dstnat;\` because the destination must be rewritten before the routing decision.
2. SNAT and masquerade go in \`type nat hook postrouting priority srcnat;\` because they need the outgoing interface, which is known only after routing.
3. \`policy accept\` in a nat chain means "do not translate", not "allow": filtering happens elsewhere.

Write narrow matches:
- Masquerade: \`oifname "eth2" masquerade\`. Without the oifname, traffic between inside networks is translated too, and inside servers lose the real client addresses.
- DNAT: match the incoming interface, the protocol and the port, then name the target: \`iifname "eth2" tcp dport 8080 dnat to 10.0.20.10:80\`. Leave out the port match and **every** port on the public address goes to the inside host.

Finally, a DNAT rule only rewrites. The forward chain still has to allow the translated traffic, which is the next skill.
`,
    example: {
      problem: 'Publish srv01\'s SSH server (10.0.20.10, port 22) on rtr01\'s public address as **TCP port 2222**, arriving on eth2. Which rule, and in which chain?',
      steps: [
        'The connection starts outside, so this is **destination NAT**.',
        'DNAT belongs in the nat chain on the **prerouting** hook (`type nat hook prerouting priority dstnat;`).',
        'Match narrowly: arriving on eth2, TCP, destination port 2222.',
        'Rewrite to the inside address **and** port: `dnat to 10.0.20.10:22`.',
        'Result: `iifname "eth2" tcp dport 2222 dnat to 10.0.20.10:22`.',
      ],
      answer: 'In the prerouting nat chain: iifname "eth2" tcp dport 2222 dnat to 10.0.20.10:22 (plus a forward rule for 10.0.20.10 port 22).',
    },
    drills: [
      {
        id: 'nat-write-rules-d1', kind: 'multi', level: 'beginner', concepts: ['net.nat'], learn: ['lesson/nat/skills', 'lesson/nat/what'],
        prompt: 'dev01 (10.0.30.25) must download updates from the Internet through rtr01, whose uplink eth2 has the **fixed** address 203.0.113.2. Which postrouting rules would make that work? Select all that apply.',
        options: [
          { text: 'oifname "eth2" masquerade', correct: true },
          { text: 'oifname "eth2" snat to 203.0.113.2', correct: true },
          { text: 'iifname "eth2" dnat to 10.0.30.25', misconception: 'DNAT is for connections that start outside, and it belongs in prerouting. This connection starts inside.' },
          { text: 'oifname "eth2" snat to 10.0.30.1', misconception: '10.0.30.1 is private too. Replies to it can no more be routed over the Internet than replies to 10.0.30.25.' },
        ],
        explanation: 'Both forms of source NAT work with a fixed uplink address: masquerade looks it up each time, snat to names it. The source must become a public address.',
      },
      {
        id: 'nat-write-rules-d2', kind: 'text', level: 'intermediate', concepts: ['net.nat'], learn: ['lesson/nat/skills', 'lesson/nat/deploy'],
        prompt: 'Write the nftables rule (as it appears inside the prerouting nat chain) that forwards TCP port **8080** arriving on **eth2** to **10.0.20.10 port 80**.',
        accept: [
          'iifname "eth2" tcp dport 8080 dnat to 10.0.20.10:80',
          /^iifname\s+"?eth2"?\s+(ip\s+daddr\s+203\.0\.113\.2\s+)?tcp\s+dport\s+8080\s+dnat\s+(ip\s+)?to\s+10\.0\.20\.10:80$/,
          /^(ip\s+daddr\s+203\.0\.113\.2\s+)?iifname\s+"?eth2"?\s+tcp\s+dport\s+8080\s+dnat\s+(ip\s+)?to\s+10\.0\.20\.10:80$/,
        ],
        placeholder: 'rule',
        explanation: 'Match the interface, protocol and public port, then rewrite to the inside address and port: `iifname "eth2" tcp dport 8080 dnat to 10.0.20.10:80`.',
      },
      {
        id: 'nat-write-rules-d3', kind: 'text', level: 'intermediate', concepts: ['net.nat'], learn: ['lesson/nat/skills', 'lesson/nat/config'],
        prompt: 'Write the chain declaration line (type, hook and priority) for the chain that holds DNAT rules.',
        accept: [
          'type nat hook prerouting priority dstnat;',
          /^type\s+nat\s+hook\s+prerouting\s+priority\s+(dstnat|-100)\s*;?(\s*policy\s+accept\s*;?)?$/,
        ],
        placeholder: 'type ... hook ... priority ...;',
        explanation: 'DNAT must run before the routing decision, so the chain hooks into prerouting with the dstnat priority (-100). SNAT uses `type nat hook postrouting priority srcnat;`.',
      },
      {
        id: 'nat-write-rules-d4', kind: 'single', level: 'advanced', concepts: ['net.nat', 'fw.path'], learn: ['lesson/nat/skills', 'lesson/nat/config'],
        prompt: 'Someone replaced `oifname "eth2" masquerade` with a bare `masquerade` in rtr01\'s postrouting chain. Internet access still works. What changes for srv01\'s logs when ws01 (10.0.10.25) connects to it?',
        options: [
          { text: 'srv01 sees the connection coming from 10.0.20.1, rtr01\'s address on eth1, instead of 10.0.10.25', correct: true },
          { text: 'Nothing: masquerade only ever applies to the uplink', misconception: 'Without oifname the rule matches every forwarded packet, whatever interface it leaves by.' },
          { text: 'srv01 sees 203.0.113.2', misconception: 'Masquerade uses the address of the outgoing interface. Traffic to srv01 leaves through eth1, whose address is 10.0.20.1.' },
        ],
        explanation: 'Masquerade takes the outgoing interface\'s address. Unrestricted, it also translates inside-to-inside traffic, which hides the real client addresses. Restrict it with oifname "eth2".',
      },
    ],
  },
  {
    id: 'nat-filter-after-dnat',
    title: 'Write forward rules that match translated traffic',
    why: 'The most common NAT mistake is a correct NAT rule with a forward rule that never matches. Knowing what the filter sees at each hook fixes that.',
    teach: `
Netfilter runs each forwarded packet through fixed hooks, in this order:

1. **prerouting**: DNAT rewrites the destination here.
2. **routing decision**: based on the (possibly new) destination.
3. **forward**: your filter rules run here.
4. **postrouting**: SNAT and masquerade rewrite the source here.

Now read off what the forward filter sees:
- For an **inbound port forward**, DNAT has already happened. The filter sees the **inside** destination and port (10.0.20.10:80), never the public ones (203.0.113.2:8080). A rule for the public port never matches.
- For **outbound** traffic, SNAT has not happened yet. The filter sees the **original private source** (10.0.10.25), not the router's public address.

So write forward rules with inside addresses on both sides:
- Port forward: \`iifname "eth2" ip daddr 10.0.20.10 tcp dport 80 accept\`.
- Outbound: \`iifname "eth0" oifname "eth2" accept\`, or with \`ip saddr 10.0.10.0/24\` to name the office network.

What about the replies? \`ct state established,related accept\` at the top of the forward chain lets them through. conntrack recognises them as part of a known connection and reverses the translation on its own, so you never write rules for reply traffic.

On a real system, \`ct status dnat\` matches every connection that was destination-NATed, which is another way to say "whatever I published".
`,
    example: {
      problem: 'rtr01 publishes HTTPS with `iifname "eth2" tcp dport 4443 dnat to 10.0.20.10:443`. The forward chain has `policy drop`, `ct state established,related accept` and `iifname "eth2" tcp dport 4443 accept`. Connections from ext01 to 203.0.113.2:4443 time out. Fix the forward rule.',
      steps: [
        'The SYN arrives on eth2 with destination 203.0.113.2:4443.',
        'In prerouting, the DNAT rule rewrites it to **10.0.20.10:443**.',
        'In forward, the rule `tcp dport 4443` is checked against port 443: no match. Nothing else matches, so policy drop discards the SYN. No reset is sent, so ext01 times out.',
        'Write the rule for what the filter sees: `iifname "eth2" ip daddr 10.0.20.10 tcp dport 443 accept`.',
      ],
      answer: 'Replace the forward rule with iifname "eth2" ip daddr 10.0.20.10 tcp dport 443 accept.',
    },
    drills: [
      {
        id: 'nat-filter-after-dnat-d1', kind: 'text', level: 'beginner', concepts: ['net.nat', 'fw.path'], learn: ['lesson/nat/skills', 'lesson/nat/internals'],
        prompt: 'rtr01 has `iifname "eth2" tcp dport 8022 dnat to 10.0.20.10:22`. Which **destination port** must the forward rule match for this traffic?',
        accept: ['22'], placeholder: 'port',
        explanation: 'DNAT runs in prerouting, before the forward filter, so the filter already sees port 22 on 10.0.20.10. Port 8022 exists only on the outside.',
      },
      {
        id: 'nat-filter-after-dnat-d2', kind: 'single', level: 'intermediate', concepts: ['net.nat', 'fw.path'], learn: ['lesson/nat/skills', 'lesson/nat/internals'],
        prompt: 'You want rtr01\'s forward chain to let only the office network out to the Internet. Masquerade runs on eth2. Which source must the forward rule match?',
        options: [
          { text: 'ip saddr 10.0.10.0/24', correct: true },
          { text: 'ip saddr 203.0.113.2', misconception: 'Masquerade runs in postrouting, after the forward hook. In forward the packet still carries its private source.' },
          { text: 'Either works, because NAT and filtering see the same packet', misconception: 'The packet changes between the hooks. Forward sees it before source NAT and after destination NAT.' },
        ],
        explanation: 'Source NAT happens last, in postrouting. Every filter rule before it sees the original private source address.',
      },
      {
        id: 'nat-filter-after-dnat-d3', kind: 'order', level: 'intermediate', concepts: ['net.nat', 'fw.path'], learn: ['lesson/nat/skills', 'lesson/nat/internals'],
        prompt: 'Put in order what happens on rtr01 to the first packet of an **outbound** connection from ws01 to ext01.',
        items: [
          'The SYN arrives on eth0 from 10.0.10.25',
          'prerouting: no DNAT rule matches, the destination stays 203.0.113.80',
          'Routing decision: the default route points out of eth2',
          'forward: the filter rules see source 10.0.10.25',
          'postrouting: masquerade rewrites the source to 203.0.113.2',
          'The SYN leaves on eth2',
        ],
        explanation: 'The same hook order as for an inbound connection: prerouting, routing, forward, postrouting. For outbound traffic the rewrite happens at the end, so the filter sees the private source.',
      },
      {
        id: 'nat-filter-after-dnat-d4', kind: 'text', level: 'advanced', concepts: ['net.nat', 'fw.path', 'fw.stateful'], learn: ['lesson/nat/skills', 'lesson/nat/deploy'],
        prompt: 'rtr01 has `iifname "eth2" tcp dport 8080 dnat to 10.0.20.10:80` and a forward chain with policy drop and `ct state established,related accept`. Write the forward rule that allows the new connections in.',
        accept: [
          'iifname "eth2" ip daddr 10.0.20.10 tcp dport 80 accept',
          /^(iifname\s+"?eth2"?\s+)?(oifname\s+"?eth1"?\s+)?ip\s+daddr\s+10\.0\.20\.10\s+tcp\s+dport\s+80\s+(ct\s+state\s+new\s+)?accept$/,
        ],
        placeholder: 'rule',
        explanation: 'Match the translated destination: `iifname "eth2" ip daddr 10.0.20.10 tcp dport 80 accept`. The replies pass through the established,related rule.',
      },
    ],
  },
  {
    id: 'nat-read-conntrack',
    title: 'Read a conntrack entry and say which translation was applied',
    why: 'conntrack is the router\'s own record of what it translated. One line tells you whether NAT happened, which kind, and where the traffic really goes.',
    teach: `
\`conntrack -L\` lists the connections the kernel tracks. A TCP line looks like this:

\`\`\`
tcp 6 431999 ESTABLISHED src=10.0.10.25 dst=203.0.113.80 sport=52088 dport=80 src=203.0.113.80 dst=203.0.113.2 sport=80 dport=52088 [ASSURED]
\`\`\`

- \`tcp 6\`: the protocol and its number. \`431999\`: seconds until the entry expires if no more packets arrive (an established TCP connection is kept for 5 days, 432000 seconds, after its last packet). \`ESTABLISHED\`: the TCP state.
- The **first** src/dst/sport/dport set is the **original** direction: the first packet as it arrived at the router.
- The **second** set is the **reply** the router expects to receive.
- \`[UNREPLIED]\`: no reply has been seen yet. \`[ASSURED]\`: traffic has been seen in both directions.

To find the translation, compare the reply with the original **mirrored** (source and destination swapped):
1. Reply is the exact mirror: **no NAT**.
2. Reply's **destination** differs from the original **source**: **source NAT**. The reply is expected at the translated address (here 203.0.113.2, not 10.0.10.25).
3. Reply's **source** differs from the original **destination**: **destination NAT**. The reply comes from the real inside server, so that's where the connection was sent.
4. Both differ: both kinds were applied.

An untranslated outbound connection with \`[UNREPLIED]\` is the classic sign of missing masquerade: the remote side can't answer a private address.
`,
    example: {
      problem: 'What does this entry on rtr01 show?\n```\ntcp 6 431999 ESTABLISHED src=203.0.113.80 dst=203.0.113.2 sport=57920 dport=80 src=10.0.20.10 dst=203.0.113.80 sport=80 dport=57920 [ASSURED]\n```',
      steps: [
        'Original: 203.0.113.80:57920 → 203.0.113.2:80. ext01 connected to rtr01\'s public address on port 80.',
        'The mirror would be src=203.0.113.2 dst=203.0.113.80 sport=80 dport=57920.',
        'The actual reply has **src=10.0.20.10**: the reply source differs from the original destination, so destination NAT was applied.',
        'The reply destination is 203.0.113.80, the same as the original source, so no source NAT.',
      ],
      answer: 'An inbound port forward: ext01\'s connection to 203.0.113.2:80 was sent to srv01 at 10.0.20.10:80.',
    },
    drills: [
      {
        id: 'nat-read-conntrack-d1', kind: 'text', level: 'beginner', concepts: ['net.nat', 'fw.stateful'], learn: ['lesson/nat/skills', 'lesson/nat/config'],
        prompt: 'Type the command that lists every connection the router tracks, including its translation.',
        accept: ['conntrack -L', /^(sudo\s+)?conntrack\s+(-l|--dump)$/], placeholder: 'command',
        explanation: '`conntrack -L` (as root) prints one line per tracked connection, with the original and the expected reply direction.',
      },
      {
        id: 'nat-read-conntrack-d2', kind: 'single', level: 'beginner', concepts: ['net.nat', 'fw.stateful'], learn: ['lesson/nat/skills', 'lesson/nat/internals'],
        prompt: 'What does this entry on rtr01 show?',
        exhibit: 'tcp 6 431999 ESTABLISHED src=10.0.10.25 dst=10.0.20.10 sport=51514 dport=22 src=10.0.20.10 dst=10.0.10.25 sport=22 dport=51514 [ASSURED]',
        options: [
          { text: 'An SSH connection from ws01 to srv01 routed without any translation', correct: true },
          { text: 'A masqueraded connection', misconception: 'The reply is expected at 10.0.10.25, the original source. With source NAT it would be expected at the router\'s address.' },
          { text: 'A port forward to srv01', misconception: 'The reply comes from 10.0.20.10, which is the original destination. With DNAT the original destination would be a different (public) address.' },
        ],
        explanation: 'The reply part is the exact mirror of the original part, so nothing was translated. Traffic between inside networks is normally routed without NAT.',
      },
      {
        id: 'nat-read-conntrack-d3', kind: 'text', level: 'intermediate', concepts: ['net.nat', 'fw.stateful'], learn: ['lesson/nat/skills', 'lesson/nat/internals'],
        prompt: 'Which inside address and port does this connection really go to? Answer as address:port.',
        exhibit: 'tcp 6 431999 ESTABLISHED src=203.0.113.80 dst=203.0.113.2 sport=40100 dport=8080 src=10.0.20.10 dst=203.0.113.80 sport=80 dport=40100 [ASSURED]',
        accept: ['10.0.20.10:80'], placeholder: 'a.b.c.d:port',
        explanation: 'The reply\'s source is the real server: 10.0.20.10 port 80. The client connected to 203.0.113.2:8080, so the DNAT rule changed both address and port.',
      },
      {
        id: 'nat-read-conntrack-d4', kind: 'single', level: 'advanced', concepts: ['net.nat', 'fw.stateful'], learn: ['lesson/nat/skills', 'lesson/nat/internals'],
        prompt: 'What does this entry show?',
        exhibit: 'tcp 6 431999 ESTABLISHED src=203.0.113.80 dst=203.0.113.2 sport=40210 dport=80 src=10.0.20.10 dst=10.0.20.1 sport=80 dport=40210 [ASSURED]',
        options: [
          { text: 'Both DNAT and SNAT: the connection goes to srv01, which sees it coming from 10.0.20.1 instead of from ext01', correct: true },
          { text: 'DNAT only', misconception: 'Look at the reply destination: 10.0.20.1, not the original source 203.0.113.80. The source was translated too.' },
          { text: 'SNAT only', misconception: 'The reply source (10.0.20.10) differs from the original destination (203.0.113.2), so the destination was translated as well.' },
        ],
        explanation: 'Reply source ≠ original destination means DNAT; reply destination ≠ original source means SNAT. Here both differ, so srv01 answers rtr01 (10.0.20.1), and the real client address is lost in srv01\'s logs.',
      },
    ],
  },
  {
    id: 'nat-locate-fault',
    title: 'Locate a NAT fault by capturing on both sides of the router',
    why: 'NAT changes packets inside the router, so a capture on one side never shows the whole story. Comparing both sides pins the fault to the rule, the filter, the target or the server.',
    teach: `
Work through these checks in order; each rules out one place.

1. **Does the router route?** \`sysctl net.ipv4.ip_forward\` must be 1. With 0, forwarded traffic never reaches the NAT or filter rules.
2. **Capture both sides at once**: \`tcpdump -n -i eth0\` (inside) and \`tcpdump -n -i eth2\` (uplink) for outbound tests, or eth2 and the server for inbound ones.

Then read the result.

**Outbound** (inside client to the Internet):
- The packet arrives on eth0 but **nothing leaves** eth2: dropped in the forward chain (or forwarding is off). \`nft -a list ruleset\` shows which rule counters rise.
- It leaves eth2 with a **private source**: masquerade is missing or its oifname doesn't match.
- It leaves with 203.0.113.2 but no reply comes back: look beyond the router.

**Inbound** (port forward):
- It arrives on eth2 but **nothing reaches the server**: the forward chain drops it (remember, it sees the inside address and port) or the DNAT target is wrong.
- The client gets **"No route to host"**: the DNAT target address doesn't exist; rtr01's ARP fails and it sends ICMP host unreachable.
- The client gets **"Connection refused"**: the target exists but nothing listens on that port (or the DNAT names the wrong port).
- The **SYN reaches the server but no SYN-ACK returns** through the router: the server's own firewall, or its default route doesn't point at the router, so the reply bypasses the NAT.

3. **After a rule change**, existing connections keep their old translation. Test with a new connection, or clear the entry (\`conntrack -D\`, or \`conntrack -F\` on a lab router only).
`,
    example: {
      problem: 'From ext01, `curl -m 5 http://203.0.113.2/` times out. On rtr01, `tcpdump -n -i eth2 tcp port 80` shows `IP 203.0.113.80.48812 > 203.0.113.2.80: Flags [S]` repeated; `tcpdump -n -i eth1 tcp port 80` shows nothing. Where is the fault?',
      steps: [
        'The SYN arrives on eth2, so ext01 and its route to rtr01 are fine.',
        'Nothing leaves on eth1 towards srv01, so the packet dies inside rtr01.',
        'With ip_forward = 1, the candidates are the DNAT rule and the forward chain. A timeout (rather than "No route to host") means the packet was silently dropped, which points at the forward chain.',
        'Check `nft -a list ruleset`: the forward chain needs a rule for **10.0.20.10 port 80**, the translated destination. A rule written for 203.0.113.2 never matches.',
      ],
      answer: 'The forward chain drops the translated packet. Add or fix the rule for ip daddr 10.0.20.10 tcp dport 80.',
    },
    drills: [
      {
        id: 'nat-locate-fault-d1', kind: 'text', level: 'beginner', concepts: ['net.nat', 'net.routing'], learn: ['lesson/nat/skills', 'lesson/nat/troubleshoot'],
        prompt: 'Type the command that shows whether rtr01 forwards IPv4 packets at all.',
        accept: [
          'sysctl net.ipv4.ip_forward',
          /^(sudo\s+)?sysctl\s+(-n\s+)?net\.ipv4\.ip_forward$/,
          /^(sudo\s+)?sysctl\s+(-n\s+)?net\/ipv4\/ip_forward$/,
          /^cat\s+\/proc\/sys\/net\/ipv4\/ip_forward$/,
        ],
        placeholder: 'command',
        explanation: '`sysctl net.ipv4.ip_forward` prints `net.ipv4.ip_forward = 1` on a router. With 0, NAT rules never see forwarded traffic.',
      },
      {
        id: 'nat-locate-fault-d2', kind: 'single', level: 'intermediate', concepts: ['net.nat', 'fw.path'], learn: ['lesson/nat/skills', 'lesson/nat/troubleshoot'],
        prompt: 'ws01 cannot reach ext01. On rtr01, tcpdump on eth0 shows ws01\'s SYNs arriving; tcpdump on eth2 shows **nothing** leaving. What do you check?',
        options: [
          { text: 'ip_forward and the forward chain\'s rules and counters', correct: true },
          { text: 'The masquerade rule', misconception: 'A missing masquerade still lets the packet leave, with its private source. Here nothing leaves at all.' },
          { text: 'Whether ext01 is running', misconception: 'The packet never leaves rtr01, so ext01 cannot be the cause yet.' },
        ],
        explanation: 'Arriving but not leaving means the router discarded it: forwarding is off, or the forward chain drops it. Watch which rule\'s counters rise with `nft -a list ruleset`.',
      },
      {
        id: 'nat-locate-fault-d3', kind: 'single', level: 'intermediate', concepts: ['net.nat', 'tcp.handshake'], learn: ['lesson/nat/skills', 'lesson/nat/troubleshoot'],
        prompt: 'Through the port forward, ext01 gets **"Connection refused"** at once. What is the most likely cause?',
        options: [
          { text: 'The DNAT names the wrong port, or nothing listens on that port on the inside server', correct: true },
          { text: 'The forward chain drops the traffic', misconception: 'A drop sends nothing back, so ext01 would time out instead.' },
          { text: 'The DNAT target address does not exist', misconception: 'Then rtr01\'s ARP for it fails and it sends ICMP host unreachable: "No route to host".' },
        ],
        explanation: 'A refusal is a TCP reset, so a real host received the SYN and had no listener on that port. Check the port in the dnat rule and `ss -tlnp` on the server.',
      },
      {
        id: 'nat-locate-fault-d4', kind: 'single', level: 'advanced', concepts: ['net.nat', 'net.routing'], learn: ['lesson/nat/skills', 'lesson/nat/troubleshoot'],
        prompt: 'A new inside server, 10.0.20.40, is published with DNAT. tcpdump on it shows the SYN from 203.0.113.80 arriving and a SYN-ACK leaving towards **10.0.20.254**, a second router on the server network. ext01 times out. Why?',
        options: [
          { text: 'The server\'s default route points at 10.0.20.254, so the reply bypasses rtr01 and is never translated back', correct: true },
          { text: 'The forward chain on rtr01 drops the SYN', misconception: 'The SYN reached the server, so rtr01 forwarded it.' },
          { text: 'Nothing listens on the port', misconception: 'The server answers with SYN-ACK, which only happens when something listens.' },
        ],
        explanation: 'Only rtr01 holds the conntrack entry that turns the reply\'s source back into 203.0.113.2. A reply sent via another router keeps the private source, and ext01 cannot match it to its connection.',
      },
    ],
  },
];
