import type { Skill } from '../types';

// Core skills of the MTU lesson. Lab: every link is MTU 1500 in the baseline; rtr01 (10.0.10.1 on the office
// network) has eth2 as the Internet uplink to ext01 (203.0.113.80), which serves a 4.5 MB download and an
// HTTPS site. ws01 is 10.0.10.25.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'mtu-sizes',
    title: 'Work out the MSS and the ping size that fit a given MTU',
    why: 'Every MTU test and every clamping rule is a small sum. Getting it wrong by 20 or 28 bytes makes a working path look broken, or a broken one look fine.',
    teach: `
Three numbers describe one packet, and each counts different bytes.

1. **MTU** counts the whole IP packet: IP header + transport header + data. The Ethernet header (14) and FCS (4) are not part of it.
2. **MSS** counts TCP data only. Subtract the IP header and the TCP header from the MTU:
   - IPv4: MTU − 20 − 20 = MTU − **40**
   - IPv6: MTU − 40 − 20 = MTU − **60**
   With TCP timestamps, each full segment then carries 12 bytes of options, so it holds 12 bytes less data than the MSS.
3. **ping -s N** sets the ICMP **data** size. The packet adds the ICMP header (8) and the IP header:
   - IPv4: N + 8 + 20 = N + **28**
   - IPv6: N + 8 + 40 = N + **48**
   So to test an MTU, use N = MTU − 28 (IPv4) or MTU − 48 (IPv6).

Read ping's reply line carefully: \`1480 bytes from ...\` counts ICMP header plus data (1472 + 8), not the whole packet.

Common MTUs to know: Ethernet 1500, PPPoE 1492, GRE 1476, WireGuard 1420, jumbo frames 9000.

Work every answer from the formula and check it backwards: add the headers to your result and you should get the MTU again.
`,
    example: {
      problem: 'A WireGuard tunnel has MTU **1420**. What MSS do hosts behind a clamping router get for IPv4 and IPv6, and which `ping -M do -s` size tests the tunnel exactly over IPv4?',
      steps: [
        'IPv4 MSS: 1420 − 20 (IPv4) − 20 (TCP) = **1380**.',
        'IPv6 MSS: 1420 − 40 (IPv6) − 20 (TCP) = **1360**.',
        'IPv4 ping size: 1420 − 8 (ICMP) − 20 (IPv4) = **1392**.',
        'Check backwards: 1392 + 28 = 1420, and 1380 + 40 = 1420.',
      ],
      answer: 'MSS 1380 (IPv4) and 1360 (IPv6); `ping -M do -s 1392` fills the tunnel exactly over IPv4.',
    },
    drills: [
      {
        id: 'mtu-sizes-d1', kind: 'text', level: 'beginner', concepts: ['net.mtu'], learn: ['lesson/mtu/skills', 'lesson/mtu/internals'],
        prompt: 'Two servers use jumbo frames (MTU **9000**). Which MSS do they announce for IPv4 connections?',
        accept: ['8960'], placeholder: 'bytes',
        explanation: '9000 − 20 (IPv4 header) − 20 (TCP header) = 8960.',
      },
      {
        id: 'mtu-sizes-d2', kind: 'text', level: 'beginner', concepts: ['net.mtu'], learn: ['lesson/mtu/skills', 'lesson/mtu/internals'],
        prompt: 'A GRE tunnel has MTU **1476**. Which `ping -M do -s N` value sends an IPv4 packet that exactly fills it?',
        accept: ['1448'], placeholder: 'bytes',
        explanation: '1476 − 8 (ICMP header) − 20 (IPv4 header) = 1448.',
      },
      {
        id: 'mtu-sizes-d3', kind: 'text', level: 'intermediate', concepts: ['net.mtu', 'net.ipv6'], learn: ['lesson/mtu/skills', 'lesson/mtu/internals'],
        prompt: 'Which `ping -6 -M do -s N` value sends an IPv6 packet of exactly **1500** bytes?',
        accept: ['1452'], placeholder: 'bytes',
        explanation: 'The IPv6 header is 40 bytes and the ICMPv6 header 8, so 1500 − 48 = 1452. The IPv4 figure, 1472, would make a 1520-byte IPv6 packet.',
      },
      {
        id: 'mtu-sizes-d4', kind: 'text', level: 'intermediate', concepts: ['net.mtu', 'tcp.handshake'], learn: ['lesson/mtu/skills', 'lesson/mtu/internals'],
        prompt: 'A host on a PPPoE link (MTU **1492**) opens an IPv6 TCP connection. Which MSS does it announce?',
        accept: ['1432'], placeholder: 'bytes',
        explanation: '1492 − 40 (IPv6 header) − 20 (TCP header) = 1432.',
      },
      {
        id: 'mtu-sizes-d5', kind: 'single', level: 'advanced', concepts: ['net.mtu'], learn: ['lesson/mtu/skills', 'lesson/mtu/internals'],
        prompt: 'ws01 runs `ping -M do -s 1472 10.0.20.10` and gets `1480 bytes from 10.0.20.10: icmp_seq=1 ttl=63`. How large was the IP packet that crossed the network?',
        options: [
          { text: '1500 bytes', correct: true },
          { text: '1480 bytes', misconception: 'ping\'s reply line counts the ICMP header and data (1472 + 8). The IPv4 header adds another 20 bytes.' },
          { text: '1472 bytes', misconception: '1472 is the ICMP data you asked for. The ICMP and IP headers come on top of it.' },
          { text: '1518 bytes', misconception: 'That is the Ethernet frame (with 14 bytes of header and 4 of FCS). The MTU and the packet size do not include them.' },
        ],
        explanation: '1472 data + 8 ICMP + 20 IPv4 = 1500, the largest packet a standard Ethernet link carries.',
      },
    ],
  },
  {
    id: 'mtu-measure',
    title: 'Measure the path MTU with ping -M do and tracepath',
    why: 'You need the actual largest size that crosses a path before you can say which link is too small, or prove that the path is fine.',
    teach: `
\`ping -M do\` sets the **DF (Don't Fragment)** bit, so no router may fragment the packet. A packet that is too big is either reported or lost, and that is what you measure.

1. **Start at full size**: \`ping -c 2 -M do -s 1472 DST\` (1500 bytes over IPv4). On Windows the same test is \`ping -f -l 1472 DST\`.
2. **Read the result**. There are four outcomes:
   - Replies: the whole path carries 1500.
   - \`From ROUTER ... Frag needed and DF set (mtu = N)\`: a router reported that its next hop carries only N. PMTUD is working, and N is the bottleneck.
   - \`ping: local error: message too long, mtu=N\`: your own kernel refuses to send, because it already knows the path MTU (from the interface or a cached PMTU).
   - **Silence**: the packet vanished without an error. That is a black hole or a mismatch.
3. **Bisect** on silence: halve the gap between a size that works and one that doesn't until they are 1 byte apart. The largest size that passes + 28 = the path MTU.
4. **Find where it drops**: \`tracepath -n DST\` shows \`pmtu N\` at the hop where the path MTU falls and ends with \`Resume: pmtu N\`.
5. **See the cache**: after PMTUD worked, \`ip route get DST\` shows \`mtu N\`. Linux keeps it for 10 minutes.

Why is silence the important result? A router that reports "Frag needed" proves PMTUD works and TCP will adapt. Silence means TCP will not adapt either, so large transfers will hang.
`,
    example: {
      problem: 'From ws01, testing towards ext01:\n```\n$ ping -c 1 -M do -s 1472 203.0.113.80\nFrom 10.0.10.1 icmp_seq=1 Frag needed and DF set (mtu = 1420)\n$ ping -c 1 -M do -s 1472 203.0.113.80\nping: local error: message too long, mtu=1420\n$ ping -c 1 -M do -s 1392 203.0.113.80\n1400 bytes from 203.0.113.80: icmp_seq=1 ttl=63 time=1.1 ms\n```',
      steps: [
        'The first ping got "Frag needed" **from 10.0.10.1**, rtr01: rtr01\'s next hop towards ext01 carries only 1420-byte packets.',
        'The second ping failed locally: ws01\'s kernel cached PMTU 1420 for 203.0.113.80 and refuses to send 1500 bytes there.',
        '1392 + 28 = 1420, and that size gets a reply, so the full path carries 1420.',
        'An error came back, so PMTUD works: TCP from ws01 will lower its segment size by itself. The question left is whether 1420 on rtr01\'s uplink is intended (a tunnel) or a misconfiguration.',
      ],
      answer: 'The path MTU is 1420, set by rtr01\'s uplink, and PMTUD is working.',
    },
    drills: [
      {
        id: 'mtu-measure-d1', kind: 'text', level: 'beginner', concepts: ['net.mtu'], learn: ['lesson/mtu/skills', 'lesson/mtu/troubleshoot'],
        prompt: 'Bisecting with `ping -M do`, size 1412 gets replies and 1413 gets nothing. What is the path MTU?',
        accept: ['1440'], placeholder: 'bytes',
        explanation: 'Largest passing data size + 28 (ICMP 8 + IPv4 20) = 1412 + 28 = 1440.',
      },
      {
        id: 'mtu-measure-d2', kind: 'text', level: 'beginner', concepts: ['net.mtu'], learn: ['lesson/mtu/skills', 'lesson/mtu/operate'],
        prompt: 'Type the command that discovers the path MTU to **203.0.113.80** hop by hop, without resolving names.',
        accept: ['tracepath -n 203.0.113.80', /^(sudo\s+)?tracepath\s+(-4\s+)?-n\s+(-4\s+)?203\.0\.113\.80$/i, /^(sudo\s+)?tracepath\s+203\.0\.113\.80\s+-n$/i], placeholder: 'command',
        explanation: '`tracepath -n` prints each hop by address with `pmtu N` where the path MTU drops, and a `Resume: pmtu N` summary.',
      },
      {
        id: 'mtu-measure-d3', kind: 'single', level: 'intermediate', concepts: ['net.mtu', 'net.icmp'], learn: ['lesson/mtu/skills', 'lesson/mtu/internals'],
        prompt: 'You run `ping -M do -s 1472 DST` and get `ping: local error: message too long, mtu=1400`. Which machine refused the packet?',
        options: [
          { text: 'Your own host: its kernel already knows a path MTU of 1400 for DST', correct: true },
          { text: 'The first router, which sent "fragmentation needed"', misconception: 'A router\'s report shows as "From ROUTER ... Frag needed and DF set". "local error" means the packet never left your host.' },
          { text: 'The destination, which rejected an oversized ping', misconception: 'The packet was never sent. "local error" comes from your own kernel.' },
        ],
        explanation: '"local error: message too long" comes from the sending kernel, using the interface MTU or a PMTU it cached earlier (`ip route get DST` shows it).',
      },
      {
        id: 'mtu-measure-d4', kind: 'single', level: 'intermediate', concepts: ['net.mtu', 'net.icmp'], learn: ['lesson/mtu/skills', 'lesson/mtu/troubleshoot'],
        prompt: 'For a destination behind a VPN, `ping -M do -s 1472` gets no reply and no error, while `-s 1300` gets replies. What does that pattern tell you about PMTUD on this path?',
        options: [
          { text: 'It is not working: large packets vanish without the ICMP message that would tell the sender', correct: true },
          { text: 'It is working: the replies at 1300 show the path adapted', misconception: 'The 1300 replies show small packets pass. PMTUD working would mean an error (Frag needed) for the large size.' },
          { text: 'Nothing: ping cannot test PMTUD, only TCP can', misconception: '`-M do` sets DF exactly as TCP does, so routers handle the ping the same way.' },
        ],
        explanation: 'A working PMTUD path answers an oversized DF packet with "Frag needed". Silence means the message is filtered or a link has mismatched MTUs: a black hole.',
      },
    ],
  },
  {
    id: 'mtu-diagnose',
    title: 'Recognise an MTU fault and tell a black hole from a link mismatch',
    why: 'MTU faults pass every "is it up?" test. Recognising the pattern saves hours spent on servers and firewall rules that are fine, and telling the two causes apart tells you where to look.',
    teach: `
1. **Spot the signature: small works, big hangs.** Ping, DNS, the SSH login and \`curl -I\` (headers only) work. Downloads stop at 0 bytes, TLS handshakes time out (the certificate message fills full-size packets), \`git clone\` and \`apt update\` hang, pages half load.
2. **Prove it is about size.** Compare \`curl -I URL\` with a full download, then measure with \`ping -M do\` (previous skill).
3. **Decide which of the two causes it is.**
   - **PMTUD black hole**: a link in the path really is smaller, and a router reports it, but a firewall drops the ICMP "fragmentation needed" (IPv4 type 3 code 4) or ICMPv6 "packet too big" (type 2). Rules that drop ICMP before \`ct state established,related accept\`, or stateless ACLs, do this.
   - **MTU mismatch on one link**: the two ends of the same link disagree (1500 vs 1492, 9000 vs 1500). The receiving interface drops oversized frames on arrival. No router makes a forwarding decision, so **no ICMP is ever generated**. Switches work below IP and never send ICMP, so a switch that doesn't carry jumbo frames between two 9000-byte hosts drops them silently.
4. **Locate it.** \`tracepath\`, then \`ip link\` on **both ends** of each suspicious link, including tunnel and PPPoE interfaces. Check ICMP rules on every firewall on the path. \`tcpdump\` shows the SYN MSS values and the same full-size segment retransmitted again and again.

Why does TCP's own MSS not prevent this? Each host announces an MSS from its own interface. A smaller link in the middle, or a disagreement on one link, is invisible to both endpoints.
`,
    example: {
      problem: 'Two backup servers on the same switch were set to MTU 9000. SSH between them works. Backups hang. A capture on the sender shows the same 8948-byte segment retransmitted repeatedly, and no ICMP. Both servers show `mtu 9000` in `ip link`.',
      steps: [
        'Small packets (SSH keystrokes) pass and large ones vanish: the MTU signature.',
        'There is no ICMP at all, so no router reported anything: either a router\'s message is being dropped, or no router is involved.',
        'The servers are on the same switch, so there is no router between them. The only device in the path is the switch.',
        'Switches never send ICMP. If the switch ports are not set for jumbo frames, it drops every frame above 1500 silently.',
      ],
      answer: 'An MTU mismatch at layer 2: enable jumbo frames on the switch ports (every device in the path), or set the servers back to 1500.',
    },
    drills: [
      {
        id: 'mtu-diagnose-d1', kind: 'multi', level: 'beginner', concepts: ['net.mtu'], learn: ['lesson/mtu/skills', 'lesson/mtu/what'],
        prompt: 'A path has an MTU black hole. Which of these will typically still work? Select all that apply.',
        options: [
          { text: 'ping with default size', correct: true },
          { text: 'A DNS lookup', correct: true },
          { text: 'Logging in over SSH', correct: true },
          { text: 'Downloading a 4.5 MB file over HTTP', misconception: 'A download fills full-size packets, which are the ones lost in a black hole. It stalls at 0 bytes.' },
          { text: 'A TLS handshake to an HTTPS site', misconception: 'The server\'s certificate message fills full-size packets, so the handshake times out.' },
        ],
        explanation: 'Small packets fit through the smaller link and pass; anything that sends full-size packets hangs. That contrast is the MTU signature.',
      },
      {
        id: 'mtu-diagnose-d2', kind: 'single', level: 'intermediate', concepts: ['net.mtu', 'fw.stateful'], learn: ['lesson/mtu/skills', 'lesson/mtu/internals'],
        prompt: 'A firewall\'s forward chain starts with `ip protocol icmp drop`, followed by `ct state established,related accept`. A router behind it has a 1400-byte tunnel. What happens to large TCP transfers through it?',
        options: [
          { text: 'They hang: the "fragmentation needed" messages are dropped before the related rule can accept them', correct: true },
          { text: 'They work: "fragmentation needed" is accepted as related', misconception: 'It would be, if the related rule came first. Rules are evaluated in order, and the ICMP drop matches first.' },
          { text: 'They work but slowly, because the router fragments the packets', misconception: 'TCP sets DF, so routers drop oversized packets instead of fragmenting them, and rely on the ICMP message.' },
        ],
        explanation: 'The router drops each 1500-byte DF packet and sends "fragmentation needed", which the firewall discards. The sender never learns to send smaller packets: a black hole.',
      },
      {
        id: 'mtu-diagnose-d3', kind: 'single', level: 'intermediate', concepts: ['net.mtu'], learn: ['lesson/mtu/skills', 'lesson/mtu/internals'],
        prompt: 'Two hosts, each with MTU 1500, talk through a router that sends their traffic over a 1400-byte tunnel. Each SYN carries `mss 1460`. Why doesn\'t the MSS exchange protect them?',
        options: [
          { text: 'Each host derives its MSS from its own interface and cannot see the tunnel in the middle', correct: true },
          { text: 'MSS only applies to UDP', misconception: 'MSS is a TCP option. It is UDP that it never helps.' },
          { text: 'The router removes the MSS option from SYNs', misconception: 'Routers forward the option unchanged unless MSS clamping is configured, and clamping would fix the problem, not cause it.' },
        ],
        explanation: 'Both sides announce 1460 from their 1500-byte interfaces, so both send 1500-byte packets. Only PMTUD or MSS clamping on the router can account for the tunnel.',
      },
      {
        id: 'mtu-diagnose-d4', kind: 'text', level: 'advanced', concepts: ['net.mtu', 'net.icmp'], learn: ['lesson/mtu/skills', 'lesson/mtu/internals'],
        prompt: 'Your firewall must let IPv4 path MTU discovery work. Which ICMP **type** number carries "fragmentation needed"?',
        accept: ['3', 'type 3'], placeholder: 'type',
        explanation: '"Fragmentation needed" is ICMP type 3 (destination unreachable), code 4. Allow type 3, and for IPv6 ICMPv6 type 2 (packet too big).',
      },
    ],
  },
  {
    id: 'mtu-fix',
    title: 'Fix an MTU problem at its cause, or clamp the MSS where you can\'t',
    why: 'Once you have found the small link or the filtered ICMP, you need to pick the fix that removes the cause, apply it persistently, and know what a workaround such as clamping does not cover.',
    teach: `
The fixes, from best to worst:

1. **Correct the MTUs.** Make both ends of each link equal, and set tunnel interfaces to their real payload size.
   - Runtime: \`ip link set dev eth2 mtu 1500\`. It takes effect at once, but is lost at reboot.
   - Persistent (ifupdown, as in the lab): \`mtu 1500\` in the interface's stanza in /etc/network/interfaces. Others: netplan \`mtu:\`, NetworkManager \`802-3-ethernet.mtu\`, systemd-networkd \`MTUBytes=\`.
2. **Let PMTUD's ICMP through.** Allow ICMP type 3 (all codes) and ICMPv6 type 2 on every firewall on the path, normally by placing \`ct state established,related accept\` before any ICMP drop. Never "drop all ICMP".
3. **Clamp the MSS on the router at the bottleneck.** The router rewrites the MSS option in forwarded SYNs, so the endpoints never send TCP segments that don't fit:
   \`\`\`
   tcp flags syn tcp option maxseg size set rt mtu
   \`\`\`
   in the forward chain, matching traffic leaving the small interface (\`oifname "eth2"\`). \`rt mtu\` sets the MSS to the route MTU − 40. It is standard on PPPoE and VPN gateways, but it helps **TCP only**: large UDP packets still hit the limit.
4. **Lower the MTU on clients.** It works for the clients you changed, hides the cause, and every new device needs the same change.

After any fix, verify the whole path: \`ping -M do -s 1472 DST\` and \`tracepath -n DST\`, then repeat the full download that failed.
`,
    example: {
      problem: 'rtr01\'s provider changed the uplink so that it carries only 1492-byte packets, and rtr01\'s eth2 is now set to MTU **1492** to match. Clients on the LAN have MTU 1500. You want TCP connections from the LAN to work without touching the clients. What do you add on rtr01, and what MSS will the clients\' SYNs carry when they leave eth2?',
      steps: [
        'The bottleneck is rtr01\'s eth2, and the clients cannot see it, so clamp on rtr01, in the forward chain, for SYNs leaving eth2.',
        'Rule: `oifname "eth2" tcp flags syn tcp option maxseg size set rt mtu`.',
        '`rt mtu` uses the route MTU of eth2, 1492, minus 40: 1492 − 40 = **1452**.',
        'Persist it in /etc/nftables.conf, check with `nft -c -f`, reload, and confirm with `tcpdump -n -i eth2 tcp` that SYNs show `mss 1452`.',
      ],
      answer: 'Add the clamping rule on rtr01 for SYNs leaving eth2. The clients\' SYNs leave with mss 1452 instead of 1460.',
    },
    drills: [
      {
        id: 'mtu-fix-d1', kind: 'text', level: 'beginner', concepts: ['net.mtu'], learn: ['lesson/mtu/skills', 'lesson/mtu/deploy'],
        prompt: 'Type the iproute2 command that sets eth2\'s MTU to **1492** at runtime.',
        accept: [
          'ip link set dev eth2 mtu 1492',
          /^(sudo\s+)?ip\s+l(i(nk?)?)?\s+set\s+(dev\s+)?eth2\s+mtu\s+1492$/i,
          /^(sudo\s+)?ip\s+l(i(nk?)?)?\s+set\s+mtu\s+1492\s+(dev\s+)?eth2$/i,
        ], placeholder: 'command',
        explanation: '`ip link set dev eth2 mtu 1492` changes it immediately. For it to survive a reboot, add `mtu 1492` to eth2\'s stanza in /etc/network/interfaces.',
      },
      {
        id: 'mtu-fix-d2', kind: 'text', level: 'intermediate', concepts: ['net.mtu', 'tcp.handshake'], learn: ['lesson/mtu/skills', 'lesson/mtu/deploy'],
        prompt: 'A router clamps with `tcp option maxseg size set rt mtu` on SYNs leaving its WireGuard interface (MTU **1420**). Which MSS do forwarded IPv4 SYNs carry?',
        accept: ['1380'], placeholder: 'bytes',
        explanation: '`rt mtu` sets the MSS to the route MTU minus 40 for IPv4: 1420 − 40 = 1380.',
      },
      {
        id: 'mtu-fix-d3', kind: 'order', level: 'intermediate', concepts: ['net.mtu'], learn: ['lesson/mtu/skills', 'lesson/mtu/internals'],
        prompt: 'Put these fixes for a path MTU problem in the order this skill ranks them, from the best to the worst.',
        items: [
          'Make both ends of each link agree on the MTU',
          'Allow ICMP type 3 and ICMPv6 type 2 through every firewall',
          'Clamp the TCP MSS on the router at the bottleneck',
          'Lower the MTU on each affected client',
        ],
        explanation: 'Correcting the MTU removes the cause. Allowing the ICMP lets PMTUD adapt every protocol. Clamping helps TCP only. Changing clients helps only those clients and hides the cause.',
      },
      {
        id: 'mtu-fix-d4', kind: 'single', level: 'advanced', concepts: ['net.mtu'], learn: ['lesson/mtu/skills', 'lesson/mtu/internals'],
        prompt: 'MSS clamping is in place on a VPN gateway and web traffic works. Which problem can still remain?',
        options: [
          { text: 'Large UDP datagrams, such as big DNS answers, are still lost', correct: true },
          { text: 'SSH logins fail', misconception: 'SSH is TCP, so its segments are clamped too. And logins use small packets anyway.' },
          { text: 'HTTPS handshakes time out', misconception: 'HTTPS runs over TCP, so the clamped MSS keeps the certificate message within the tunnel MTU.' },
        ],
        explanation: 'The MSS is a TCP option, so clamping only shapes TCP segments. UDP traffic larger than the path MTU still depends on PMTUD or a correct MTU.',
      },
    ],
  },
];
