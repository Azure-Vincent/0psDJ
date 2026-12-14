import type { Lesson } from '../types';

export const MTU_LESSON: Lesson = {
  id: 'mtu',
  moduleId: 'A',
  title: 'MTU, fragmentation and path MTU discovery',
  level: 'advanced',
  summary: 'Why packet size matters. You will see how link MTU relates to frame size, how IPv4 fragmentation and the DF bit work, what the TCP MSS is, and how path MTU discovery uses ICMP "fragmentation needed" / "packet too big". Then black holes, MSS clamping on tunnels and PPPoE, and how to measure the path MTU with ping and tracepath.',
  concepts: ['net.mtu', 'net.icmp', 'tcp.handshake'],
  mode: 'simulated',

  what: `
Every link has a limit on how big a packet it can carry. That limit is the **MTU (maximum transmission unit)**: the largest IP packet the link can carry in one frame. The number depends on the kind of link:
- Standard Ethernet: **1500 bytes**. On top of that, the frame adds 14 bytes of header and a 4-byte checksum (FCS), plus 4 bytes for an 802.1Q [VLAN](#/lesson/vlan/internals) tag.
- Links with extra encapsulation carry less, because the wrapper takes up room: PPPoE 1492, GRE 1476, WireGuard 1420, IPsec around 1400.
- Data-centre links with **jumbo frames**: 9000.

So what happens when a packet is larger than the next link's MTU? It depends on the protocol and on one flag:
- **IPv4 without DF**: the router **fragments** it, and the receiver reassembles the pieces.
- **IPv4 with DF (Don't Fragment)**, which is what TCP uses on Linux, Windows and macOS: the router **drops** it and returns **ICMP "fragmentation needed"** with the next-hop MTU. The sender then knows to send smaller packets. This is **path MTU discovery (PMTUD)**.
- **IPv6**: routers never fragment. They send **ICMPv6 "packet too big"**.

### Why this is a troubleshooting topic
MTU problems have a signature you'll learn to recognise: **small things work, big things hang**. They're easy to miss, because most "is it up?" tests only send small packets.
- **Works**: ping, DNS, the SSH login, \`curl -I\` (headers).
- **Hangs**: file downloads (stuck at 0 bytes), TLS handshakes (the certificate message fills full-size packets), \`git clone\`, \`apt update\`, half-loaded web pages.

There are two causes:
1. **MTU mismatch on a link**: the two ends disagree (1500 vs 1492, 9000 vs 1500). Frames larger than the receiver's MTU are dropped **silently**, and there is no ICMP for this.
2. **PMTUD black hole**: a firewall drops the ICMP "fragmentation needed", so the sender never hears about the problem and keeps retransmitting full-size packets.

:::practice
Q: After a VPN was introduced, users report that intranet pages load half and then stop, while logins work. Why is this an MTU symptom and not a server problem?
A: "**Small works, big hangs**" is the MTU signature. Logins and small requests fit in small packets, while full pages need full-size packets, and those are too big for the tunnel and get lost.
Q: Which of the two MTU causes can never produce an ICMP message, and why?
A: An **MTU mismatch on one link**. The receiving interface drops the oversized frame itself, so no router is involved that could report it.
:::

### In the lab
In the baseline, every link uses MTU 1500. rtr01's **eth2** is the Internet uplink to ext01 (203.0.113.80), which gives you something big to fetch: a 4.5 MB download (\`http://203.0.113.80/downloads/tools-2.4.1.tar.gz\`) and an HTTPS site. You can change an MTU with \`ip link set dev X mtu N\` (at runtime) or with \`mtu N\` in /etc/network/interfaces (persistent).

> Simulated: per-interface MTU, the DF bit (TCP and \`ping -M do\`), ICMP "fragmentation needed" / ICMPv6 "packet too big" with the next-hop MTU, the per-destination PMTU cache (\`ip route get\` shows it), silent drops of oversized frames, TCP MSS in SYNs, segmentation, retransmission with exponential backoff (tcp_retries2), \`ping -s/-M\`, \`tracepath\`, nftables MSS clamping (\`tcp option maxseg size set rt mtu\`). Not simulated: IPv4 fragments as separate packets, PLPMTUD (RFC 8899) probing, segment-by-segment sending of HTTP bodies beyond 64 KiB.
`,

  internals: `
### Sizes on the wire
Before anything else, you need to know which bytes each number counts. Here's a full-size TCP packet inside an Ethernet frame:
\`\`\`
| Ethernet 14 | IPv4 20 | TCP 20 (+12 options) | data | FCS 4 |
              |<------------------ IP packet: MTU 1500 ------->|
                        |<- MSS 1460 announced in the SYN ->|
\`\`\`
- **MTU** counts the IP packet: IP header + transport header + data.
- **MSS** (maximum segment size) counts TCP data only. For IPv4 that's MTU − 20 (IPv4) − 20 (TCP) = **1460**, and for IPv6 it's MTU − 40 − 20 = **1440**. Linux announces this value in the SYN (you'll see the option "mss 1460" in tcpdump). With timestamps, each segment then carries 12 bytes of options, so full segments hold 1448 bytes of data.
- **ping -s N** sets the ICMP data size, so the packet is N + 8 (ICMP) + 20 (IP) bytes. That makes \`ping -M do -s 1472\` exactly 1500 bytes, which is the largest packet that fits standard Ethernet.

:::practice
Q: A WireGuard tunnel has MTU 1420. Which \`ping -M do -s N\` size makes a packet of exactly 1420 bytes over IPv4?
A: Subtract the ICMP header (8) and the IPv4 header (20): 1420 − 28 = **1392**.
Q: Without options, how much TCP data fits in one IPv4 packet on a link with MTU 1400?
A: 1400 − 20 (IPv4) − 20 (TCP) = **1360** bytes, and that is the MSS such a host announces.
:::

### TCP's protection: the MSS
TCP has a built-in way to avoid oversized packets. Each side announces the MSS it derives from **its own** interface MTU, and each sender uses the smaller of the peer's MSS and its own path MTU. So a host on a 1492 link announces 1452, and the other side never sends more than that.

Notice what this covers and what it doesn't. Each host only knows its own interface. That is why MTU problems appear only when the bottleneck is **between** the endpoints (a tunnel, PPPoE on a router) or when **one side of a link** disagrees with the other.

:::practice
Q: Two hosts both have MTU 1500, but a router between them sends the traffic through a tunnel with MTU 1400. Does the MSS exchange protect this connection?
A: **No.** Each host announces 1460 from its own 1500-byte MTU, and neither knows about the 1400-byte tunnel in the middle. Only path MTU discovery (or MSS clamping on the router) can deal with it.
Q: A host with MTU 1500 talks to a host on a PPPoE link with MTU 1492. Which MSS does each one announce, and what size do they use?
A: The first announces 1460, the second 1452. Each sender uses the smaller value, so segments carry at most **1452** bytes of data and fit the PPPoE link.
:::

### Path MTU discovery step by step (RFC 1191, RFC 8201)
For a bottleneck in the middle of the path, the sender has to find out the hard way. Let's follow one packet:
1. The sender transmits a 1500-byte segment with DF set.
2. It reaches a router whose next hop has MTU 1492. The router can't forward it, so it drops it and returns **ICMP type 3 code 4** "fragmentation needed". That message includes the next-hop MTU (1492) and the start of the dropped packet.
3. The sender's kernel stores **PMTU 1492** for that destination (\`ip route get DST\` shows \`mtu 1492\`, expiring after 10 minutes), and TCP retransmits the data in smaller segments.
4. Applications notice nothing but a short delay. If you want to watch the mechanism, use \`ping -M do\`: the first attempt reports "Frag needed and DF set (mtu = 1492)" from the router, and the next one fails locally with "message too long, mtu=1492".

:::practice
Q: After PMTUD has worked, which command shows the path MTU the kernel learned for 203.0.113.80, and how long is it kept?
A: \`ip route get 203.0.113.80\` shows \`mtu N\`. Linux keeps it for **10 minutes**.
Q: What information in the router's ICMP "fragmentation needed" message makes PMTUD work?
A: The **MTU of the next hop** (and the start of the dropped packet, so the sender knows which connection it belongs to).
:::

### What breaks it
PMTUD depends on that ICMP message getting back to the sender. Three things get in the way:
- **ICMP filtered**: "block all ICMP" rules on firewalls or hosts drop the "fragmentation needed" messages. Stateful firewalls normally accept them as **related** to the connection (\`ct state established,related accept\`). But rules placed before that one, or stateless ACLs, break PMTUD. The result is a **black hole**.
- **Mismatched MTU on one link**: if a host or router interface has a smaller MTU than the other end of the same link, it discards frames from the other end on receipt. No router is involved, so no ICMP is generated at all. The same applies to **switches**, because they work below IP and never send ICMP. Say two servers use jumbo frames (MTU 9000), but a switch between them only handles 1500-byte frames. The switch silently drops every large frame. Small packets (SSH keystrokes) pass, and large ones (a backup stream, \`ping -M do -s 8972\`) vanish without an error. That's why jumbo frames must be enabled on every device in the layer-2 path.
- **Tunnels and overlays** (VPN, VXLAN, GRE, PPPoE) that reduce the MTU on a path whose endpoints do not know about it.

:::practice
Q: SSH sessions work, but \`scp\` of a large file stalls at 0 %. A firewall in the path has \`ip protocol icmp drop\` as its first rule. Explain the stall.
A: The large packets are too big for a link in the path. The router's "fragmentation needed" messages are dropped by that rule, so the sender never learns to send smaller packets and keeps retransmitting full-size ones. That is a **PMTU black hole**. Small SSH packets fit, so they pass.
Q: Why can a mismatched MTU between the two ends of one link never be reported with ICMP?
A: The oversized frame is discarded by the **receiving interface** itself. No router makes a forwarding decision, so nothing generates an ICMP message.
:::

### The fixes, from best to worst
1. **Correct MTUs**: make both ends of each link equal, and set tunnel interfaces to the real payload size. This removes the cause.
2. **Allow the ICMP that PMTUD needs**: ICMP type 3 (all codes, especially 4) and ICMPv6 type 2 (packet too big). Never "drop all ICMP" (see RFC 4890 for IPv6).
3. **MSS clamping** on the router at the bottleneck. The router rewrites the MSS option in SYNs, so the endpoints never send packets that do not fit: \`tcp flags syn tcp option maxseg size set rt mtu\` (nftables) or \`ip tcp adjust-mss 1452\` (Cisco). This is standard on PPPoE and VPN gateways. It only helps TCP.
4. Lowering the MTU on clients: this works for those clients only. It's a workaround, not a fix.

:::practice
Q: MSS clamping is configured on a PPPoE router. Which traffic does it **not** help?
A: Anything that is not TCP, for example large **UDP** packets (DNS with large answers, some VPNs). MSS is a TCP option.
Q: Why is lowering the MTU on every client the worst fix?
A: It helps only the clients you changed, it hides the real cause (the link or the filtered ICMP), and every new device needs the same workaround.
:::

### Measuring
You don't have to guess the path MTU. These tools let you measure it:
- \`ping -M do -s 1472 DST\` (Linux) / \`ping -f -l 1472 DST\` (Windows): does a full-size packet pass? If not, bisect the size down until it does. The largest size that passes + 28 = path MTU.
- \`tracepath -n DST\`: discovers the path MTU hop by hop (look for the \`pmtu 1492\` lines and "Resume: pmtu 1492").
- \`ip link\` on both ends of every link, and \`ip route get DST\` for the cached PMTU.
- \`tcpdump\`: look for the SYN MSS values, repeated retransmissions of the same full-size segment, and any ICMP "need to frag" messages.

:::practice
Q: \`ping -M do -s 1372 DST\` gets replies, but \`-s 1373\` gets no answer at all. What is the path MTU, and what does the silence suggest?
A: Largest size + 28 = 1372 + 28 = **1400**. Silence (instead of "Frag needed") for bigger sizes suggests that the ICMP message is filtered, or an MTU mismatch on a link: a black hole, not a working PMTUD.
Q: Which tool finds the path MTU hop by hop?
A: \`tracepath -n DST\`. It shows \`pmtu N\` for each hop and a "Resume: pmtu N" summary.
:::

`,

  deployment: [
    {
      id: 'linux-mtu',
      platform: 'Linux: set and verify MTU',
      summary: 'Runtime and persistent MTU changes, and checking the path. Steps marked "simulated" work in the sandbox.',
      prerequisites: ['Root access; know the MTU of the other end of the link (switch port, provider, tunnel).'],
      steps: [
        { title: 'Show MTUs', command: 'ip link show\nip -d link show eth2', what: 'The mtu value of every interface.', why: 'Both ends of a link must agree; sub-interfaces (VLAN) cannot exceed their parent.', expected: '4: eth2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP', simulated: true },
        { title: 'Change at runtime', command: 'sudo ip link set dev eth2 mtu 1500', what: 'Takes effect immediately and clears the learned path MTUs.', why: 'Use to test; lost at reboot.', expected: '', simulated: true },
        { title: 'Make it persistent (ifupdown)', command: 'sudoedit /etc/network/interfaces\n\niface eth2 inet static\n    address 203.0.113.2/24\n    gateway 203.0.113.1\n    mtu 1500\n\nsudo ifreload -a', what: 'The mtu option in the interface stanza.', why: 'netplan: `mtu: 1500` under the interface; NetworkManager: `nmcli con mod NAME 802-3-ethernet.mtu 1500`; systemd-networkd: `MTUBytes=` in [Link].', expected: '', simulated: true },
        { title: 'Verify the path', command: 'ping -c 2 -M do -s 1472 203.0.113.80\ntracepath -n 203.0.113.80', what: 'A full-size packet with DF set, then the hop-by-hop PMTU.', why: 'Proves the whole path carries 1500 bytes, not just the first link.', expected: '1480 bytes from 203.0.113.80: icmp_seq=1 ttl=63 time=0.9 ms\n     Resume: pmtu 1500 hops 2 back 2 ', simulated: true },
      ],
    },
    {
      id: 'mss-clamp',
      platform: 'Linux router: MSS clamping (PPPoE, VPN)',
      summary: 'Make TCP endpoints use segments that fit a smaller uplink.',
      prerequisites: ['A router whose uplink or tunnel has a smaller MTU than the LAN.'],
      steps: [
        { title: 'Add the rule', command: 'sudo nft add rule inet filter forward oifname "eth2" tcp flags syn tcp option maxseg size set rt mtu', what: 'Rewrites the MSS option of SYNs leaving via eth2 to the route MTU minus 40.', why: '"rt mtu" follows the interface/route MTU automatically; a fixed value (`set 1452`) is also possible. Clamping in both directions needs the rule for SYN-ACKs too (iifname "eth2").', expected: '', simulated: true },
        { title: 'Persist it', command: 'sudoedit /etc/nftables.conf   # in chain forward:\n        oifname "eth2" tcp flags syn tcp option maxseg size set rt mtu\nsudo nft -c -f /etc/nftables.conf && sudo systemctl reload nftables', what: 'Same rule in the configuration file.', why: 'Runtime rules disappear at reboot.', expected: '', simulated: true },
        { title: 'Check the effect', command: 'sudo tcpdump -n -i eth2 -c 4 tcp', what: 'SYNs leaving eth2 should carry the clamped MSS.', why: 'Compare with the same SYN on the LAN side (mss 1460).', expected: 'IP 203.0.113.2.45451 > 203.0.113.80.80: Flags [S], seq ..., options [mss 1452,...]', simulated: true },
        { title: 'iptables equivalent', command: 'iptables -t mangle -A FORWARD -o ppp0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu', what: 'The classic form on older systems and many appliances.', why: 'Older systems and many appliances still use iptables. --clamp-mss-to-pmtu is the equivalent of nft "set rt mtu"; the rule belongs in the mangle table FORWARD chain for traffic leaving the smaller interface.', expected: '' },
      ],
    },
    {
      id: 'windows-cisco-mtu',
      platform: 'Windows and Cisco IOS',
      summary: 'Checking and setting MTU elsewhere.',
      prerequisites: [],
      steps: [
        { title: 'Windows', command: 'netsh interface ipv4 show subinterfaces\nping -f -l 1472 203.0.113.80\nnetsh interface ipv4 set subinterface "Ethernet0" mtu=1500 store=persistent', what: 'Show MTU, test with DF (-f) and data size (-l), set persistently.', why: '"Packet needs to be fragmented but DF set." = too big for the path.', expected: 'Reply from 203.0.113.80: bytes=1472 time<1ms TTL=63' },
        { title: 'Cisco IOS', command: 'show interfaces Gi0/1 | include MTU\ninterface Gi0/1\n ip mtu 1492\n ip tcp adjust-mss 1452', what: 'Interface MTU, IP MTU and MSS clamping.', why: 'adjust-mss is the IOS equivalent of nft maxseg clamping.', expected: 'MTU 1500 bytes, BW 1000000 Kbit/sec' },
      ],
    },
  ],

  configIntro: `
Most MTU mistakes are arithmetic mistakes. The calculator below does the sums for you: it works out the IP MTU, the TCP MSS (IPv4/IPv6), the largest \`ping -M do -s\` that fits, and the clamping rule for common encapsulations.
`,

  configFiles: [
    {
      platform: 'Linux',
      items: [
        { path: '/etc/network/interfaces (mtu N)', purpose: 'Persistent MTU per interface (ifupdown, the lab).' },
        { path: '/etc/netplan/*.yaml (mtu:)', purpose: 'Ubuntu netplan.' },
        { path: '/etc/NetworkManager/system-connections/*.nmconnection ([ethernet] mtu=)', purpose: 'NetworkManager profiles.' },
        { path: '/etc/systemd/network/*.network ([Link] MTUBytes=)', purpose: 'systemd-networkd.' },
        { path: '/etc/nftables.conf (tcp option maxseg size set rt mtu)', purpose: 'MSS clamping on routers.' },
        { path: '/proc/sys/net/ipv4/ip_no_pmtu_disc, tcp_mtu_probing', purpose: 'Kernel PMTUD behaviour (default: PMTUD on, probing off).' },
      ],
    },
  ],

  directives: [
    { name: 'mtu (interface)', compiledDefault: '1500 (Ethernet), 65536 (lo)', recommended: 'Equal on both ends of each link', explanation: 'Largest IP packet sent on the interface; frames larger than it are dropped on receipt.', security: 'Not a security setting, but oversized frames dropped on receipt produce failures that look like filtering; document MTUs so they are not mistaken for firewall problems.' },
    { name: 'tcp option maxseg size set rt mtu', compiledDefault: '—', recommended: 'On routers with PPPoE/VPN/tunnel uplinks', explanation: 'Clamps the MSS of forwarded SYNs to the route MTU − 40.', security: 'Rewrites a TCP header field of forwarded traffic; harmless, and it affects only SYN segments.' },
    { name: 'ICMP type 3 (destination unreachable) / ICMPv6 type 2', compiledDefault: 'accepted as related by stateful firewalls', recommended: 'Never drop ("ct state related accept" first; RFC 4890 for IPv6)', explanation: 'Carries "fragmentation needed" / "packet too big" for PMTUD.', security: 'Dropping it does not improve security; it creates black holes.' },
    { name: 'net.ipv4.tcp_mtu_probing', compiledDefault: '0', recommended: '1 on hosts behind known black holes', explanation: 'Packetization-layer PMTUD: TCP lowers the segment size itself after repeated timeouts (RFC 4821). Not modelled in the simulator.', security: 'None; it only changes how the host reacts to lost large segments.' },
    { name: 'net.ipv4.ip_no_pmtu_disc', compiledDefault: '0', recommended: '0', explanation: '1 = send without DF (allow fragmentation). Hides problems and costs performance.', security: 'Fragmented packets are harder for firewalls and IDS to inspect and are often dropped; keep PMTUD on.' },
  ],

  troubleshootingIntro: `
### When small things work and big things hang
The method has three parts. First you prove that packet **size** is the problem, then you measure the largest size that gets through, and then you find the link or firewall that's responsible.

1. **Prove it is about size.** These are the typical signs: \`curl -I URL\` (headers only, small) works but \`curl -m 20 -o /dev/null URL\` (a full download) times out with "0 out of N bytes received"; SSH logs in but printing a large file with \`cat\` freezes; HTTPS handshakes time out ("SSL connection timeout") while plain HTTP headers work.
2. **Find the largest packet that gets through.** Run \`ping -M do -s 1472 DST\`. \`-M do\` sets the Don't Fragment bit, and 1472 bytes of data plus 28 bytes of headers makes a 1500-byte packet. Then try smaller sizes (1464, 1400…). If a router answers "Frag needed and DF set (mtu = N)", path MTU discovery is working and N is the bottleneck. **Silence** for big sizes with replies for small ones tells a different story: big packets vanish without a word, which points to an MTU mismatch or an ICMP black hole.
3. **Locate the link.** \`tracepath -n DST\` shows where the path MTU drops. Then compare \`ip link\` (the mtu value) on both ends of each suspicious link, and include tunnel and PPPoE interfaces.
4. **Check ICMP filtering** on every firewall along the path. Path MTU discovery depends on ICMP type 3 ("fragmentation needed") and, for IPv6, ICMPv6 type 2 ("packet too big") being allowed back, usually as "related" traffic. If a firewall drops those messages, the sender never learns that it has to send smaller packets.
5. **Capture.** \`tcpdump -n -i IF tcp\` shows the MSS each side announces in its SYN. When big packets are lost, it also shows the same full-size segment being retransmitted again and again.

:::practice
Q: \`ping -M do -s 1472 DST\` gets "Frag needed and DF set (mtu = 1420)" from a router. Is path MTU discovery working, and what is the bottleneck?
A: Yes, it is working, because a router reported its next-hop MTU. The bottleneck link carries **1420**-byte packets.
Q: Downloads from one site hang. \`tracepath\` shows pmtu 1500 all the way, but \`ping -M do -s 1472\` gets no answer while \`-s 1300\` does. What do you suspect?
A: Big packets **vanish without an error**. That means an MTU mismatch on a link, or a firewall dropping the ICMP messages (a black hole). Compare the MTU on both ends of each link and check ICMP filtering.
:::

`,


  errorMap: [
    { message: 'From 10.0.10.1 icmp_seq=1 Frag needed and DF set (mtu = 1492)', layer: 'PMTUD', meaning: 'A router\'s next hop has MTU 1492; PMTUD works.', firstCheck: 'Is 1492 expected (tunnel, PPPoE) or a misconfiguration?' },
    { message: 'ping: local error: message too long, mtu=1492', layer: 'Sender', meaning: 'The local kernel already knows the path MTU (cache or interface) and refuses to send.', firstCheck: 'ip route get DST; ip link' },
    { message: 'curl: (28) Operation timed out after 20000 milliseconds with 0 out of 4718592 bytes received', layer: 'Transport', meaning: 'Connection and headers fine, data never arrives: classic MTU symptom.', firstCheck: 'ping -M do with decreasing sizes' },
    { message: 'curl: (28) SSL connection timeout', layer: 'Transport / TLS', meaning: 'The server\'s certificate flight (full-size packets) never arrived.', firstCheck: 'Compare with curl -I http:// to the same host; ping -M do' },
    { message: 'Packet needs to be fragmented but DF set. (Windows ping -f)', layer: 'Sender', meaning: 'Windows equivalent of "message too long".', firstCheck: 'Lower -l until it passes' },
    { message: 'ICMP 203.0.113.80 unreachable - need to frag (mtu 1492) (tcpdump)', layer: 'PMTUD', meaning: 'The fragmentation-needed message on the wire. If you see it leave the router but not arrive at the sender, a firewall drops it.', firstCheck: 'Firewall rules for ICMP on the path' },
  ],

  scenarioIds: ['mtu-uplink-mismatch'],
  assessmentId: 'mtu',
  references: [
    { title: 'RFC 1191: Path MTU Discovery', url: 'https://www.rfc-editor.org/rfc/rfc1191' },
    { title: 'RFC 8201: Path MTU Discovery for IP version 6', url: 'https://www.rfc-editor.org/rfc/rfc8201' },
    { title: 'RFC 2923: TCP Problems with Path MTU Discovery (black holes)', url: 'https://www.rfc-editor.org/rfc/rfc2923' },
    { title: 'RFC 4821: Packetization Layer Path MTU Discovery', url: 'https://www.rfc-editor.org/rfc/rfc4821' },
    { title: 'RFC 4890: Recommendations for Filtering ICMPv6 Messages in Firewalls', url: 'https://www.rfc-editor.org/rfc/rfc4890' },
    { title: 'nftables wiki: Mangling packet headers (maxseg)', url: 'https://wiki.nftables.org/wiki-nftables/index.php/Mangling_packet_headers' },
    { title: 'tracepath(8)', url: 'https://manpages.debian.org/bookworm/iputils-tracepath/tracepath.8.en.html' },
  ],
};
