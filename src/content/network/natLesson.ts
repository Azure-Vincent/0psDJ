import type { Lesson } from '../types';

export const NAT_LESSON: Lesson = {
  id: 'nat',
  moduleId: 'A',
  title: 'NAT: masquerade and port forwarding',
  level: 'intermediate',
  summary: 'Why private networks need address translation, how source NAT (masquerade) and destination NAT (port forwarding) rewrite packets, how conntrack reverses the translation for the replies, and where NAT sits in relation to filtering.',
  concepts: ['net.nat', 'net.routing', 'fw.stateful', 'fw.path'],

  what: `
**Network Address Translation (NAT)** means that a router rewrites the addresses (and often the ports) in packets as they pass through it. It builds on two things you've already met: routing ([IP networking](#/lesson/ipnet/what)) and ports ([Transport and DNS](#/lesson/transport/what)).

### Why NAT exists
There are only about four billion IPv4 addresses, and that's too few for every device to have its own. So internal networks use the reusable **private ranges** of RFC 1918, which aren't routed on the Internet, and they share a few **public addresses** through NAT.

Here are the special ranges you should be able to recognise:
- **Private** (RFC 1918), and there are only these three: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16.
- *Link-local*: **169.254.0.0/16**. This is an address a computer gives itself when DHCP fails, and it's valid only on its own network segment.
- Loopback: **127.0.0.0/8**.
- Documentation and examples: **192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24**.

:::practice
Q: Which of these are RFC 1918 private addresses: 172.20.1.5, 172.32.1.5, 192.168.100.1, 100.64.0.1?
A: **172.20.1.5** (it's inside 172.16.0.0/12, which runs to 172.31.255.255) and **192.168.100.1**. 172.32.1.5 is outside the /12, and 100.64.0.1 isn't RFC 1918.
Q: Why can't a server on the Internet reply directly to 10.0.10.25?
A: Private addresses are **not routed** on the Internet, so the reply would have nowhere to go. The router has to replace 10.0.10.25 with a public address.
:::

### Two directions
NAT comes in two kinds, and which one you need depends on where the connection starts:
- **Source NAT (SNAT), often as masquerade**: this is for connections that start **inside** and go out.
  - If the uplink address is **dynamic** (DHCP, PPPoE), use \`masquerade\`. It looks up the interface address for every new connection, and it forgets its translations when the interface goes down, so a new address works straight away.
  - If the uplink address is **fixed**, \`snat to 203.0.113.2\` does the same job with slightly less work per connection.
- **Destination NAT (DNAT), also called port forwarding**: this is for connections that start **outside** and come in. It's how a server with a private address is **published** on the Internet.

:::practice
Q: Which kind of NAT do you need so that staff can browse the web, and which kind so that customers can reach the company's web server inside?
A: For staff browsing you need **source NAT / masquerade** (the connections start inside). For the published server you need **destination NAT / port forwarding** (the connections start outside).
Q: A branch router gets its public address by PPPoE, and the address changes every night. Do you use masquerade or snat to?
A: **masquerade**, because it uses the interface's current address for each new connection.
:::

### In the lab
The lab has a small stand-in for the Internet so that you can watch NAT work:
- **rtr01** has a third interface, **eth2**, with the address **203.0.113.2** on the "Internet" network 203.0.113.0/24. That network stands in for real public addresses.
- Its ruleset has a \`table ip nat\` with two rules: \`oifname "eth2" masquerade\` and \`iifname "eth2" tcp dport 80 dnat to 10.0.20.10:80\` (so web requests go to srv01).
- **ext01** (203.0.113.80) is a host on that "Internet", and it has no route to any private network.

> Simulated: nftables NAT chains (prerouting, postrouting, masquerade, snat, dnat with an optional port), per-connection translations that reverse replies, the conntrack listing, the order relative to the filter hooks, and per-hop notes showing every rewrite. Not simulated: reverse translation of ICMP error messages, masquerade port collisions.
`,

  internals: `
### Where NAT happens inside the router
On Linux, packet filtering and NAT are both done by **netfilter**. Netfilter inspects packets at fixed points on their way through the kernel, and those points are called **hooks**. NAT uses two of them: **prerouting** (right after a packet arrives) and **postrouting** (right before it leaves).

\`\`\`
              prerouting            forward               postrouting
 eth2 in ──▶ [DNAT: change dst] ──▶ routing ──▶ [filter] ──▶ [SNAT/masquerade: change src] ──▶ eth1/eth0 out
                                    │
                                    └──▶ input (local)    output ──▶ postrouting
\`\`\`

Read the diagram from left to right, because the order matters:
- **DNAT happens in prerouting, before the routing decision.** The router needs to know the real destination before it can choose the right outgoing interface.
- **SNAT and masquerade happen in postrouting, after the routing decision and after filtering.** By then the outgoing interface is known, so masquerade can use its address.
- **The result:** the forward filter sits between the two, so it sees the **inside addresses**. That means the DNAT destination (10.0.20.10:80, not 203.0.113.2:80) and the original private source (10.0.10.25, not 203.0.113.2). Firewall rules in the forward chain must therefore be written for those addresses. Getting this wrong is one of the most common NAT mistakes.

:::practice
Q: A router forwards public TCP 2222 to an inside server with \`dnat to 10.0.20.30:22\`. The forward chain has policy drop. Which destination address and port must the forward rule match?
A: The **translated** ones: \`ip daddr 10.0.20.30 tcp dport 22\`. DNAT has already happened in prerouting, so the forward filter never sees port 2222.
Q: Why can masquerade only run in postrouting and not in prerouting?
A: Masquerade uses the address of the **outgoing** interface. The outgoing interface is only known after the routing decision, and that comes after prerouting.
:::

### Only the first packet looks at the NAT rules
The kernel tracks every connection in its **connection tracking table** (conntrack). NAT rules are only checked for the **first packet** of a connection (conntrack state NEW). The kernel saves the decision with the connection. Every later packet of that flow, in both directions, is then translated the same way without looking at the rules again.

That's why changing a NAT rule doesn't affect connections that are already open. They keep their old translation until they end, or until you clear them with \`conntrack -F\`.

:::practice
Q: You fix a port forward rule, but a client that has an SSH session open through the old rule still reaches the old server. Is the fix broken?
A: No. That connection was translated when it started, and the decision is stored in conntrack. **New** connections use the fixed rule, while the old one keeps its translation until it ends or its conntrack entry is cleared.
Q: Why is \`conntrack -F\` risky on a busy production router?
A: It clears **every** tracked connection, not only the one you're testing, and that can break all the translated connections passing through the router.
:::

### Replies are translated back automatically
Let's follow an outbound web request with masquerade, hop by hop:
\`\`\`
ws01 → rtr01:   10.0.10.25:52088  → 203.0.113.80:80
rtr01 → ext01:  203.0.113.2:52088 → 203.0.113.80:80     (source rewritten)
ext01 → rtr01:  203.0.113.80:80   → 203.0.113.2:52088
rtr01 → ws01:   203.0.113.80:80   → 10.0.10.25:52088    (destination rewritten back)
\`\`\`

Notice that nobody wrote a rule for the reply. The router rewrites its destination back on its own, from the saved translation.

Inbound with DNAT, the mirror image happens: the destination is rewritten on the way in, and the **source of the reply** is rewritten back to the public address on the way out. This is essential, because a client only accepts a reply that comes from the address it contacted. If a reply arrived from 10.0.20.10 instead of 203.0.113.2, the client's TCP stack would ignore it.

:::practice
Q: An inside web server 10.0.20.10 is published as 203.0.113.2:80. Its reply leaves the router towards an Internet client. What is the reply's source address on the Internet side?
A: **203.0.113.2**, port 80. The router rewrites the reply's source back to the public address, because the client only accepts replies from the address it contacted.
Q: Why would a client ignore a reply that arrived with source 10.0.20.10 instead of 203.0.113.2?
A: Its TCP connection is with 203.0.113.2. A packet from another address doesn't belong to any connection it knows, so its TCP stack discards it.
:::

### conntrack shows both directions
\`\`\`
tcp 6 117 ESTABLISHED src=10.0.10.25 dst=203.0.113.80 sport=52088 dport=80 src=203.0.113.80 dst=203.0.113.2 sport=80 dport=52088 [ASSURED]
\`\`\`
Each entry has two sets of addresses and ports. The first set is the packet as it arrived (the **original** direction). The second set is the **reply** the router expects.

How do you tell whether NAT was applied? If the second set is the first with source and destination swapped and nothing else changed, nothing was translated. Here that's not the case: the reply is expected at 203.0.113.2, so the source was masqueraded.

:::practice
Q: A conntrack entry reads \`src=10.0.30.7 dst=198.51.100.9 sport=40112 dport=443 src=198.51.100.9 dst=10.0.30.7 sport=443 dport=40112 [UNREPLIED]\`. Was the connection translated, and what does UNREPLIED suggest?
A: It wasn't translated: the reply part is the original with source and destination swapped and nothing more, so the router expects replies at the **private** address. Combined with [UNREPLIED], this points to **missing masquerade**: the remote side can't reply to 10.0.30.7.
Q: For an inbound port forward, which half of the conntrack entry shows the inside server's address?
A: The **reply** half. Its source is the inside server (the DNAT target), while the original half still shows the public address the client connected to.
:::
`,

  deployment: [
    {
      id: 'nft-nat',
      platform: 'Linux router: nftables NAT',
      summary: 'Turn a Debian machine with two interfaces into a NAT router for a private LAN and publish one internal service. Steps marked "simulated" work on rtr01 in the sandbox.',
      prerequisites: ['Debian 12 with an inside interface (eth0, 10.0.10.1/24) and an uplink (eth2) with a public or upstream address.', 'nftables installed and enabled.', 'Console access: a firewall mistake can lock out SSH.'],
      steps: [
        { title: 'Enable routing', command: 'echo "net.ipv4.ip_forward = 1" | sudo tee /etc/sysctl.d/99-forward.conf\nsudo sysctl --system\nsysctl net.ipv4.ip_forward', what: 'Allows the kernel to forward packets between interfaces, persistently.', why: 'Without forwarding, NAT has nothing to translate.', expected: 'net.ipv4.ip_forward = 1', simulated: true },
        { title: 'Add the NAT table', command: 'sudoedit /etc/nftables.conf\n\ntable ip nat {\n\tchain prerouting {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n\t\tiifname "eth2" tcp dport 80 dnat to 10.0.20.10:80\n\t}\n\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t\toifname "eth2" masquerade\n\t}\n}', what: 'Masquerades everything leaving the uplink and forwards public port 80 to the web server.', why: 'nat chains need "type nat" and the dstnat/srcnat priorities. Policy accept in nat chains only means "do not translate".', expected: '', simulated: true },
        { title: 'Filter what is forwarded', command: '\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t\tct state established,related accept\n\t\tiifname "eth0" oifname "eth2" accept\n\t\tiifname "eth2" ip daddr 10.0.20.10 tcp dport 80 accept\n\t}', what: 'Allows LAN → Internet, the published web server, and replies.', why: 'Note the inside address and port in the inbound rule: DNAT has already happened when the forward hook runs.', expected: '', simulated: true },
        { title: 'Load and check', command: 'sudo nft -c -f /etc/nftables.conf && sudo systemctl reload nftables\nsudo nft list table ip nat', what: 'Validates, then loads the ruleset atomically.', why: 'A syntax error leaves the old ruleset active instead of none.', expected: 'table ip nat {\n\tchain prerouting {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n\t\tiifname "eth2" tcp dport 80 dnat to 10.0.20.10:80\n\t}\n...', simulated: true },
        { title: 'Test both directions', command: '# inside → outside (on ws01)\ncurl -I http://203.0.113.80/\n# outside → published service (on ext01)\ncurl -I http://203.0.113.2/\n# on the router\nsudo conntrack -L', what: 'One outbound and one inbound connection, then the translation table.', why: 'Always test a published service from OUTSIDE: from inside it may work for other reasons (or fail because of hairpinning).', expected: 'HTTP/1.1 200 OK\n...\ntcp  6 117 ESTABLISHED src=203.0.113.80 dst=203.0.113.2 sport=57920 dport=80 src=10.0.20.10 dst=203.0.113.80 sport=80 dport=57920 [ASSURED] mark=0 use=1', simulated: true },
        { title: 'Watch translation on the wire', command: 'sudo tcpdump -n -i eth0 tcp port 80\nsudo tcpdump -n -i eth2 tcp port 80', what: 'Capture the same flow on both sides of the router.', why: 'The inside capture shows private addresses, the uplink capture the public one: the clearest proof NAT is (or is not) applied.', expected: 'eth0: IP 10.0.10.25.58318 > 203.0.113.80.80: Flags [S] ...\neth2: IP 203.0.113.2.58318 > 203.0.113.80.80: Flags [S] ...', simulated: true },
      ],
    },
    {
      id: 'iptables',
      platform: 'Linux: the same with iptables (legacy syntax)',
      summary: 'Many guides and older systems use iptables; on Debian 12 these commands are translated to nftables by iptables-nft.',
      prerequisites: ['iptables package.'],
      steps: [
        { title: 'Masquerade and port forward', command: 'sudo iptables -t nat -A POSTROUTING -o eth2 -j MASQUERADE\nsudo iptables -t nat -A PREROUTING -i eth2 -p tcp --dport 80 -j DNAT --to-destination 10.0.20.10:80\nsudo iptables -A FORWARD -i eth2 -d 10.0.20.10 -p tcp --dport 80 -j ACCEPT\nsudo iptables -t nat -L -n -v', what: 'Same three rules in iptables syntax.', why: 'Recognising both syntaxes matters when reading existing systems; do not mix iptables and nft rules on one host.', expected: 'Chain POSTROUTING (policy ACCEPT)\n pkts bytes target     prot opt in  out   source    destination\n   12   720 MASQUERADE all  --  *   eth2  0.0.0.0/0 0.0.0.0/0' },
      ],
    },
    {
      id: 'windows-nat',
      platform: 'Windows',
      summary: 'Windows offers NAT mostly for Hyper-V/containers and simple port proxies.',
      prerequisites: ['Windows 10/11 or Server with Hyper-V.'],
      steps: [
        { title: 'NAT for an internal virtual switch', command: 'New-VMSwitch -Name LabNAT -SwitchType Internal\nNew-NetIPAddress -IPAddress 192.168.100.1 -PrefixLength 24 -InterfaceAlias "vEthernet (LabNAT)"\nNew-NetNat -Name LabNAT -InternalIPInterfaceAddressPrefix 192.168.100.0/24\nGet-NetNat', what: 'Creates a NAT network for VMs (masquerade behind the host\'s address).', why: 'Common for lab environments on a laptop.', expected: 'Name                             : LabNAT\nInternalIPInterfaceAddressPrefix : 192.168.100.0/24\nActive                           : True' },
        { title: 'Port forward to a VM', command: 'Add-NetNatStaticMapping -NatName LabNAT -Protocol TCP -ExternalIPAddress 0.0.0.0 -ExternalPort 8080 -InternalIPAddress 192.168.100.10 -InternalPort 80', what: 'DNAT of host port 8080 to a VM\'s port 80.', why: 'The Windows equivalent of a dnat rule.', expected: '' },
      ],
    },
  ],

  configIntro: `
NAT rules live in nftables chains of type \`nat\`, and they're kept separate from the filter rules. The NAT inspector below sends one connection through a fresh copy of the lab. It shows you the same flow on both sides of rtr01, together with the router's conntrack table, so you can see the packet before and after translation.
`,


  configFiles: [
    {
      platform: 'Linux',
      items: [
        { path: '/etc/nftables.conf', purpose: 'table ip nat { prerouting (dnat), postrouting (snat/masquerade) } next to the filter table.' },
        { path: '/etc/sysctl.d/*.conf', purpose: 'net.ipv4.ip_forward = 1 (persistent).' },
        { path: 'conntrack -L / conntrack -F', purpose: 'List / flush tracked flows including their translations.' },
        { path: 'nft list table ip nat', purpose: 'Active NAT rules.' },
      ],
    },
  ],

  directives: [
    { name: 'type nat hook prerouting priority dstnat', compiledDefault: '(chain must be created)', recommended: 'One per family/table', explanation: 'Where DNAT rules go. Runs before routing.', security: 'A DNAT rule publishes an inside service: pair it with a narrow forward rule.' },
    { name: 'type nat hook postrouting priority srcnat', compiledDefault: '(chain must be created)', recommended: 'One per family/table', explanation: 'Where SNAT/masquerade rules go. Runs after routing and filtering.', security: '' },
    { name: 'masquerade', compiledDefault: '', recommended: 'On the uplink when its address is dynamic', explanation: 'SNAT to the address of the outgoing interface, looked up per new connection.', security: 'Restrict with oifname so internal traffic is not translated.' },
    { name: 'snat to ADDR', compiledDefault: '', recommended: 'On uplinks with a static public address', explanation: 'SNAT to a fixed address.', security: '' },
    { name: 'dnat to ADDR[:PORT]', compiledDefault: '', recommended: 'Match iifname + protocol + port', explanation: 'Rewrite the destination (and optionally port) of new inbound connections.', security: 'A DNAT without a port match forwards EVERY port to the inside host.' },
    { name: 'net.ipv4.ip_forward', compiledDefault: '0', recommended: '1 on routers only', explanation: 'Enables routing between interfaces.', security: 'A host with forwarding on and a permissive forward chain is a router for anyone who points a route at it.' },
  ],

  troubleshootingIntro: `
### Capture on both sides of the router
NAT changes packets inside the router. So the most useful evidence you can get is a comparison: what the packet looks like when it arrives, and what it looks like when it leaves.

1. **Does the router route at all?** \`sysctl net.ipv4.ip_forward\` must show 1. If it's 0, NAT rules make no difference.
2. **Outbound: does the packet leave translated?** Run \`tcpdump -n -i eth2\` on the router while you test. If you see a private source address on the Internet-facing interface, masquerade is missing or doesn't match. If you see nothing at all, the packet was dropped in the forward chain: check which rule's counters go up with \`nft -a list ruleset\`.
3. **Inbound: does the packet reach the inside server?** Run \`tcpdump\` on the server. If nothing arrives, look at the forward filter (remember, it sees the translated address) or for a wrong DNAT target. If the SYN arrives but there's no answer, look at the server's own firewall or its route back.
4. **What did conntrack record?** \`conntrack -L\` lists the connections. Compare the original and reply directions. A DNAT entry that points at an unexpected address leads you straight to the faulty rule.
5. **Old connections:** after you change NAT rules, existing connections keep their old translation. On a lab router, \`conntrack -F\` clears them. Be careful in production, though: it resets every tracked connection, not only the one you're testing.

:::practice
Q: tcpdump on the router's Internet side shows \`IP 10.0.30.7.51022 > 198.51.100.9.443: Flags [S]\`. What does the private source tell you?
A: The packet left **untranslated**, so masquerade is missing or doesn't match this traffic (check the postrouting rule's oifname).
Q: An inbound port forward doesn't work. tcpdump on the inside server shows the SYN arriving, but no SYN-ACK. Where do you look?
A: At the **server**: its own firewall or its route back (its default gateway must be the router, or the replies never return through the NAT).
:::

### Typical mistakes
These are the NAT faults you'll meet most often, with what each one looks like:
- **No masquerade:** packets leave with private source addresses. The remote side can't send replies to 10.x addresses (on the real Internet, providers drop such packets), so outbound connections time out.
- **Wrong DNAT target:** the router faithfully forwards to an address that doesn't exist (ARP fails, and the router sends ICMP host unreachable) or to the wrong port (a reset comes back: "Connection refused").
- **Filtering on the public port:** say 8080 is translated to port 80. A forward rule that matches \`dport 8080\` never matches, because the filter sees port 80. Match the inside address and port instead (or, on a real system, \`ct status dnat\`).
- **Hairpin NAT:** inside clients that use the **public** address of an inside server need an extra SNAT rule, so that replies return through the router (this isn't modelled in the simulator).
- **ip_forward=0:** if the router doesn't route, its NAT rules are never reached.

:::practice
Q: A forward rule allows \`tcp dport 2222\` for a port forward that translates 2222 to 22. Connections time out. Why?
A: The forward filter sees the **translated** port 22, so a rule for 2222 never matches. Match the inside address and port 22 instead.
Q: A DNAT points to 10.0.20.99, which doesn't exist. What does an outside client most likely see?
A: An error after a moment: the router can't ARP 10.0.20.99, so it answers with **ICMP host unreachable** ("No route to host").
:::
`,

  errorMap: [
    { message: 'Outbound connections time out; tcpdump on the uplink shows 10.x sources', layer: 'NAT (source)', meaning: 'Masquerade (SNAT) is missing, or its rule names a different interface, so private addresses leave untranslated and replies never come back.', firstCheck: 'nft list table ip nat: oifname of the masquerade rule' },
    { message: 'Port forward times out; inside server sees nothing', layer: 'Filter after DNAT', meaning: 'The forward chain drops the packet. Remember that it sees the already-translated inside address and port.', firstCheck: 'nft -a list ruleset: which rule counters increase?' },
    { message: 'Port forward: "No route to host" from outside', layer: 'NAT (destination)', meaning: 'The DNAT target does not exist; the router\'s ARP fails and it sends ICMP host unreachable.', firstCheck: 'dnat to … address; ip neigh on the router' },
    { message: 'Port forward: "Connection refused"', layer: 'NAT target service', meaning: 'The DNAT rule points at the wrong port, or no service listens on that port on the inside server.', firstCheck: 'ss -tlnp on the inside server' },
    { message: 'Works from outside, not from inside using the public address', layer: 'Hairpin NAT', meaning: 'Inside clients reach the inside server through its public address, but the server replies directly, bypassing the router, so the client ignores the reply.', firstCheck: 'Use internal DNS (split horizon) or add hairpin SNAT' },
  ],

  scenarioIds: ['nat-no-masquerade', 'nat-dnat-typo', 'nat-filter-order'],
  assessmentId: 'nat',
  references: [
    { title: 'RFC 1918: Address Allocation for Private Internets', url: 'https://www.rfc-editor.org/rfc/rfc1918' },
    { title: 'RFC 3022: Traditional IP Network Address Translator', url: 'https://www.rfc-editor.org/rfc/rfc3022' },
    { title: 'RFC 4787: NAT Behavioral Requirements for Unicast UDP', url: 'https://www.rfc-editor.org/rfc/rfc4787' },
    { title: 'nftables wiki: Performing Network Address Translation', url: 'https://wiki.nftables.org/wiki-nftables/index.php/Performing_Network_Address_Translation_(NAT)' },
    { title: 'nftables wiki: Netfilter hooks', url: 'https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks' },
    { title: 'conntrack(8)', url: 'https://manpages.debian.org/bookworm/conntrack/conntrack.8.en.html' },
  ],
};
