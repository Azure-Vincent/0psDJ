import type { Skill } from '../types';

// Core skills of the IPv6 lesson. Lab: VLAN 30 is the IPv6 pilot (2001:db8:30::/64), rtr01 runs radvd
// (M and O set) and dhcpd -6, rtr01's link-local is fe80::5054:ff:fea1:4, dev01 (MAC 52:54:00:e7:00:1e)
// uses SLAAC, dev02 uses DHCPv6, srv01 is 2001:db8:20::10, ns1 is 2001:db8:10::53.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'ipv6-compress',
    title: 'Shorten and expand IPv6 addresses correctly',
    why: 'You type and read IPv6 addresses in configs, firewall rules and logs. If you can\'t tell that two spellings are the same address, or expand one to compare it, you will misread rules and miss matches.',
    teach: `
An IPv6 address is 128 bits, written as **8 groups** of 4 hex digits. Two rules shorten it, and RFC 5952 says how to apply them so the same address is always written the same way (the **canonical form**).

1. **Drop leading zeros in every group.** \`0db8\` becomes \`db8\`, \`0000\` becomes \`0\`. Only leading zeros go: \`0d00\` becomes \`d00\`, never \`d\`, because trailing zeros carry value.
2. **Find the runs of all-zero groups.** Write the address out as 8 groups and mark each run of consecutive \`0\` groups.
3. **Replace the longest run with \`::\`.** If two runs are equally long, compress the **leftmost** one. A run of only **one** zero group stays as \`0\`: \`::\` is for two or more.
4. **Use \`::\` once at most.** With two, nobody could tell how many groups each one stands for.
5. **Write hex digits in lower case.**

To **expand** an address, go the other way: count the groups you can see, and \`::\` stands for 8 minus that number of zero groups. Then pad every group to four digits. Expanding is how you check that two different-looking spellings are the same address.

A useful check when you finish: the address should have at most 7 colons, and if it has a \`::\`, the visible groups must number fewer than 8.
`,
    example: {
      problem: 'Write **2001:0db8:0000:0000:0001:0000:0000:0001** in canonical form.',
      steps: [
        'Drop leading zeros in each group: **2001:db8:0:0:1:0:0:1**.',
        'Mark the zero runs: groups 3–4 (two zeros) and groups 6–7 (two zeros).',
        'Both runs are two groups long, so they tie. RFC 5952 says compress the **leftmost** one, groups 3–4.',
        'Replace groups 3–4 with `::` and keep the second run as `0:0`: **2001:db8::1:0:0:1**.',
      ],
      answer: '2001:db8::1:0:0:1. The second run has to stay written out, because only one `::` is allowed.',
    },
    drills: [
      {
        id: 'ipv6-compress-d1', kind: 'text', level: 'beginner', concepts: ['net.ipv6'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/internals'],
        prompt: 'How many zero groups does the `::` stand for in **fe80::5054:ff:fee7:1e**?',
        accept: ['3', 'three'], placeholder: 'number',
        explanation: 'You can see 5 groups (fe80, 5054, ff, fee7, 1e). An address has 8, so `::` stands for 8 − 5 = 3 zero groups.',
      },
      {
        id: 'ipv6-compress-d2', kind: 'text', level: 'beginner', concepts: ['net.ipv6'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/internals'],
        prompt: 'Expand **2001:db8:30::1** to its full form, with all 8 groups written as 4 digits.',
        accept: ['2001:0db8:0030:0000:0000:0000:0000:0001'], placeholder: '8 groups of 4 hex digits',
        explanation: 'Visible groups: 2001, db8, 30, 1 (four). So `::` stands for 4 zero groups. Pad each group to four digits: 2001:0db8:0030:0000:0000:0000:0000:0001.',
      },
      {
        id: 'ipv6-compress-d3', kind: 'text', level: 'intermediate', concepts: ['net.ipv6'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/internals'],
        prompt: 'Write **2001:0db8:0000:0000:0001:0000:0000:0000** in canonical form.',
        accept: ['2001:db8:0:0:1::'], placeholder: '2001:db8:...',
        explanation: 'Without leading zeros: 2001:db8:0:0:1:0:0:0. The runs are groups 3–4 (two) and 6–8 (three). The longer run wins, so it becomes `::` at the end: 2001:db8:0:0:1::.',
      },
      {
        id: 'ipv6-compress-d4', kind: 'single', level: 'intermediate', concepts: ['net.ipv6'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/internals'],
        prompt: 'Which of these is the canonical form of **2001:db8:0:1:0:0:0:0a00**?',
        options: [
          { text: '2001:db8:0:1::a00', correct: true },
          { text: '2001:db8::1::a00', misconception: 'Two `::` are never allowed, because the reader could not tell how many zero groups each one replaces.' },
          { text: '2001:db8::1:0:0:0:a00', misconception: 'That compresses the single zero group after db8. The longest run is the three zeros after 1, so that is the one to replace, and a single zero group is never written as `::`.' },
          { text: '2001:db8:0:1::a', misconception: 'Only leading zeros may be dropped. 0a00 becomes a00; dropping the trailing zeros changes the value.' },
        ],
        explanation: 'Drop leading zeros: 2001:db8:0:1:0:0:0:a00. The longest zero run is groups 5–7, so it becomes `::`. The lone 0 in group 3 stays: 2001:db8:0:1::a00.',
      },
    ],
  },
  {
    id: 'ipv6-classify',
    title: 'Recognise an IPv6 address type from its first digits',
    why: 'An interface carries several IPv6 addresses at once. Telling the link-local one from the global one, or a multicast group from a host, tells you whether a host is configured, what a capture shows, and whether a router may forward a packet.',
    teach: `
The type of an IPv6 address is in its first bits, so you read the **first group** (and, for the documentation prefix, the second).

1. **\`::1\`** is loopback, the IPv6 version of 127.0.0.1.
2. **\`fe80::/10\`** is **link-local**. In practice you will always see it start with \`fe80:\`. Every IPv6 interface has one, it is only valid on its own link, and routers never forward packets with a link-local source or destination.
3. **\`ff00::/8\`**: anything starting with \`ff\` is **multicast**. \`ff02::1\` is all nodes on the link, \`ff02::2\` all routers, \`ff02::1:2\` all DHCPv6 servers, \`ff02::1:ffXX:XXXX\` a solicited-node group. A host never has a multicast address as its source.
4. **\`fc00::/7\`** is **unique local** (ULA), the private range like RFC 1918. In practice it starts with \`fd\`.
5. **\`2000::/3\`** is **global unicast**: the first hex digit is 2 or 3. These are routed on the Internet.
6. **\`2001:db8::/32\`** is the **documentation** range: it is global-looking but never routed. That is why the lab uses it.

Why does the type matter in practice? A host whose only address starts with \`fe80:\` has no global address, which means it never got a router advertisement (or DHCPv6 failed). And a default route learned from router advertisements always points to a \`fe80::\` address, because hosts learn the router from the source of its advertisement.
`,
    example: {
      problem: 'dev01 shows these addresses on eth0. What is each one?\n```\ninet6 2001:db8:30:0:5054:ff:fee7:1e/64 scope global dynamic mngtmpaddr\ninet6 fe80::5054:ff:fee7:1e/64 scope link\n```\nIts default route is `default via fe80::5054:ff:fea1:4 dev eth0 proto ra`.',
      steps: [
        '`2001:db8:30:0:…` starts with 2, so it is global unicast, and 2001:db8::/32 marks it as a documentation address. `scope global` agrees.',
        '`fe80::5054:ff:fee7:1e` starts with fe80, so it is the **link-local** address, valid only on this link. `scope link` agrees.',
        'The gateway `fe80::5054:ff:fea1:4` is also link-local: it is rtr01\'s link-local address, taken from the source of its router advertisement (`proto ra`).',
        'Both of dev01\'s addresses end in the same interface identifier, 5054:ff:fee7:1e, because both were built from its MAC.',
      ],
      answer: 'One global (documentation-range) address from SLAAC, one link-local address, and a default route via the router\'s link-local address. That is a correctly configured SLAAC host.',
    },
    drills: [
      {
        id: 'ipv6-classify-d1', kind: 'multi', level: 'beginner', concepts: ['net.ipv6'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/internals'],
        prompt: 'Which of these are **link-local** addresses? Select all that apply.',
        options: [
          { text: 'fe80::1', correct: true },
          { text: 'fe80::5054:ff:fea1:4', correct: true },
          { text: 'ff02::1', misconception: 'ff marks multicast. ff02::1 is the all-nodes group on the link, not an address of one interface.' },
          { text: 'fd00:30::1', misconception: 'fd is unique local (fc00::/7), the private range. It can be routed inside an organisation.' },
          { text: '2001:db8:30::1', misconception: 'A first digit of 2 means global unicast (here the documentation range).' },
        ],
        explanation: 'Link-local addresses are fe80::/10, and in practice they start with fe80:. ff is multicast, fd is unique local, 2 is global.',
      },
      {
        id: 'ipv6-classify-d2', kind: 'single', level: 'beginner', concepts: ['net.ipv6'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/internals'],
        prompt: 'A capture shows a packet sent to **ff02::2**. Who is meant to receive it?',
        options: [
          { text: 'Every router on the local link', correct: true },
          { text: 'Every host on the local link', misconception: 'All nodes is ff02::1. ff02::2 is the all-routers group, which is why router solicitations go there.' },
          { text: 'One host whose address ends in 2', misconception: 'Addresses starting with ff are multicast groups, not the address of a single host.' },
          { text: 'All DHCPv6 servers', misconception: 'DHCPv6 servers and relays listen on ff02::1:2.' },
        ],
        explanation: 'ff marks multicast, 02 means link scope, and ::2 is the all-routers group. A host sends its Router Solicitation there.',
      },
      {
        id: 'ipv6-classify-d3', kind: 'single', level: 'intermediate', concepts: ['net.ipv6', 'net.routing'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/troubleshoot'],
        prompt: 'A laptop in VLAN 30 shows only `inet6 fe80::5054:ff:fee7:2a/64 scope link` on eth0. What does that tell you?',
        options: [
          { text: 'It has no global address: it got no router advertisement, or its DHCPv6 failed', correct: true },
          { text: 'It is fully configured: fe80 addresses are routed inside the organisation', misconception: 'Link-local addresses are valid only on their own link. Routers never forward them, so the laptop can only talk to its neighbours.' },
          { text: 'IPv6 is disabled on the interface', misconception: 'With IPv6 disabled there would be no fe80 address either. Every IPv6-enabled interface has one.' },
        ],
        explanation: 'Every IPv6 interface gives itself a link-local address. The global address comes from SLAAC (an RA), DHCPv6 or static configuration, so its absence points at the RA or at DHCPv6.',
      },
      {
        id: 'ipv6-classify-d4', kind: 'text', level: 'intermediate', concepts: ['net.ipv6'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/internals'],
        prompt: 'An address starts with **fd**. Which prefix (in CIDR notation) does that type of address belong to?',
        accept: ['fc00::/7'], placeholder: 'prefix/len',
        explanation: 'Unique local addresses are fc00::/7. The 7-bit prefix covers both fc and fd as first byte, and the addresses in use start with fd.',
      },
    ],
  },
  {
    id: 'ipv6-eui64',
    title: 'Derive the EUI-64 interface identifier and solicited-node group from a MAC',
    why: 'Recognising a MAC inside an IPv6 address tells you which machine a link-local or SLAAC address belongs to, and the solicited-node group tells you where Neighbor Solicitations for it are sent.',
    teach: `
With **EUI-64**, the 64-bit **interface identifier** (the host half of a /64 address) is built from the 48-bit MAC address.

1. **Split the MAC in half**: \`52:54:00\` and \`e7:00:1e\`.
2. **Insert \`ff:fe\` in the middle**: \`52:54:00:ff:fe:e7:00:1e\`. That makes 64 bits.
3. **Flip the universal/local bit**, the 7th bit of the first byte, which has the value 2. In practice: if the first byte's second hex digit has the 2 bit set, remove it; if not, add it. 52 becomes 50, 00 becomes 02, 02 becomes 00, 0a becomes 08.
4. **Group into four 16-bit groups and shorten**: \`5054:00ff:fee7:001e\` becomes \`5054:ff:fee7:1e\`.
5. **Prepend the prefix**: \`fe80::\` for the link-local address, or the advertised /64 for the SLAAC address.

The **solicited-node multicast group** is where other nodes send a Neighbor Solicitation when they want this address's MAC. It is \`ff02::1:ff\` followed by the **last 24 bits** (last 6 hex digits) of the unicast address. Only nodes whose addresses end in those 24 bits join the group, so a solicitation doesn't interrupt everyone the way an ARP broadcast does.

A quick way to spot EUI-64 in any address: \`ff:fe\` in the middle of the interface identifier.
`,
    example: {
      problem: 'rtr01\'s eth3.30 has MAC **52:54:00:a1:00:04**. What is its link-local address, and which solicited-node group does a client send to when it resolves it?',
      steps: [
        'Split and insert ff:fe: `52:54:00:ff:fe:a1:00:04`.',
        'Flip the bit worth 2 in the first byte: 0x52 = 0101 0010, and clearing that bit gives 0101 0000 = **0x50**.',
        'Group in 16-bit groups: `5054:00ff:fea1:0004`, which shortens to `5054:ff:fea1:4`.',
        'Prepend fe80::, giving **fe80::5054:ff:fea1:4**. That matches the default route `via fe80::5054:ff:fea1:4` on dev01.',
        'Last 24 bits of the address: `a1:0004`, so the solicited-node group is **ff02::1:ffa1:4**.',
      ],
      answer: 'Link-local fe80::5054:ff:fea1:4; solicited-node group ff02::1:ffa1:4.',
    },
    drills: [
      {
        id: 'ipv6-eui64-d1', kind: 'text', level: 'beginner', concepts: ['net.ipv6'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/internals'],
        prompt: 'dev02 has the MAC **52:54:00:e7:00:2a**. What is its EUI-64 link-local address?',
        accept: ['fe80::5054:ff:fee7:2a', 'fe80::5054:ff:fee7:2a/64', 'fe80:0:0:0:5054:ff:fee7:2a'], placeholder: 'fe80::...',
        explanation: 'Insert ff:fe: 52:54:00:ff:fe:e7:00:2a. Flip the 2 bit of 0x52 to get 0x50: 5054:00ff:fee7:002a. Shorten and prepend fe80::, giving fe80::5054:ff:fee7:2a.',
      },
      {
        id: 'ipv6-eui64-d2', kind: 'text', level: 'intermediate', concepts: ['net.ipv6'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/internals'],
        prompt: 'A container has the MAC **02:42:ac:11:00:02**. What is its EUI-64 link-local address?',
        accept: ['fe80::42:acff:fe11:2', 'fe80::42:acff:fe11:2/64', 'fe80:0:0:0:42:acff:fe11:2'], placeholder: 'fe80::...',
        explanation: 'Insert ff:fe: 02:42:ac:ff:fe:11:00:02. The first byte 0x02 has the 2 bit set, so flipping it gives 0x00: 0042:acff:fe11:0002. Shortened: fe80::42:acff:fe11:2.',
      },
      {
        id: 'ipv6-eui64-d3', kind: 'text', level: 'intermediate', concepts: ['net.ndp'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/internals'],
        prompt: 'rtr01 wants dev01\'s MAC for **2001:db8:30:0:5054:ff:fee7:1e**. To which solicited-node multicast group does it send the Neighbor Solicitation?',
        accept: ['ff02::1:ffe7:1e', 'ff02::1:ffe7:001e', 'ff02:0:0:0:0:1:ffe7:1e'], placeholder: 'ff02::1:ff..',
        explanation: 'Take the last 24 bits of the target: the "e7" at the end of fee7 and then 001e. Append them to ff02::1:ff, which gives ff02::1:ffe7:1e.',
      },
      {
        id: 'ipv6-eui64-d4', kind: 'single', level: 'advanced', concepts: ['net.ipv6'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/internals'],
        prompt: 'Which MAC address produced the SLAAC address **2001:db8:30:0:21a:2bff:fe3c:4d5e**?',
        options: [
          { text: '00:1a:2b:3c:4d:5e', correct: true },
          { text: '02:1a:2b:3c:4d:5e', misconception: 'That forgets to flip the universal/local bit back. The identifier has 02 in its first byte, so the MAC had 00.' },
          { text: '21:a2:bf:3c:4d:5e', misconception: 'The identifier is 021a:2bff:fe3c:4d5e once the dropped leading zero is restored. Reading it without that zero shifts every digit.' },
          { text: '00:1a:2b:ff:fe:3c', misconception: 'ff:fe is the filler EUI-64 inserts in the middle. It is not part of the MAC, so you remove it.' },
        ],
        explanation: 'Restore the leading zero: 021a:2bff:fe3c:4d5e. Remove ff:fe from the middle, leaving 02:1a:2b:3c:4d:5e, then flip the 2 bit of the first byte back: 00:1a:2b:3c:4d:5e.',
      },
    ],
  },
  {
    id: 'ipv6-ra-dhcpv6',
    title: 'Predict where a host gets its address, gateway and DNS from the RA flags',
    why: 'On every IPv6 network you need to know which component hands out what. When one piece is missing (no RA, a DHCPv6 server that is blocked) you need to say exactly what the hosts will lack.',
    teach: `
A **router advertisement** (RA) is the starting point for every IPv6 host. It always provides the **default route** (via the router's link-local address) and the on-link prefix. Two flags in it, and one flag per prefix, decide the rest:

| Setting | Effect on a host that follows the flags |
|---|---|
| **A** (autonomous) on the prefix | the host builds a SLAAC address from the prefix |
| **M** (managed) | get an address (IA_NA) from **stateful DHCPv6** |
| **O** (other) | get DNS and other options from **DHCPv6** (stateless: Information-request) |

Work through it in this order:
1. **Default route**: always from the RA. DHCPv6 has no "routers" option, so without RAs a host has no IPv6 default route whatever DHCPv6 does.
2. **Address**: from SLAAC if A is set, from DHCPv6 if M is set, or both if both are set. A DHCPv6 address is installed as a **/128**; the on-link /64 route comes from the RA too.
3. **DNS**: from RDNSS in the RA, or from DHCPv6 if O (or M) is set.
4. **Client exceptions**: Debian's ifupdown with \`inet6 dhcp\` runs \`dhclient -6\` whatever the flags say, and Android has no stateful DHCPv6 at all.

The stateful DHCPv6 exchange is four messages: **Solicit** (client, from its link-local address to ff02::1:2), **Advertise** (each server, unicast), **Request** (to ff02::1:2, naming the chosen server), **Reply**. The client listens on **UDP 546** and the server on **UDP 547**. Because the Advertise comes back from the server's own address to a Solicit that went to a multicast group, conntrack sees it as a new flow, so the client's firewall needs an explicit rule for UDP 546.
`,
    example: {
      problem: 'rtr01 advertises 2001:db8:30::/64 with **AdvAutonomous on**, **AdvManagedFlag on** and **AdvOtherConfigFlag on**. dev02 runs NetworkManager. What does dev02 end up with, and from where?',
      steps: [
        'Default route: from the RA, via rtr01\'s link-local address fe80::5054:ff:fea1:4.',
        'A is on, so dev02 builds a SLAAC address from 2001:db8:30::/64 and its interface identifier.',
        'M is on, so it also runs stateful DHCPv6 and gets a second address from the range6 pool, installed as a /128.',
        'O (and M) are on, so DNS comes from DHCPv6: 2001:db8:10::53, the dhcp6.name-servers option.',
      ],
      answer: 'Two global addresses (one SLAAC /64, one DHCPv6 /128), DNS from DHCPv6, and the default route from the RA. Turning AdvAutonomous off would leave only the managed address.',
    },
    drills: [
      {
        id: 'ipv6-ra-dhcpv6-d1', kind: 'text', level: 'beginner', concepts: ['net.ipv6'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/internals'],
        prompt: 'Which UDP port must a DHCPv6 **client\'s** input chain accept for it to receive the server\'s Advertise and Reply?',
        accept: ['546', 'udp 546', 'udp/546'], placeholder: 'port',
        explanation: 'DHCPv6 clients listen on UDP 546 and servers on UDP 547. The client needs an explicit rule, because conntrack does not tie the unicast Advertise to the multicast Solicit.',
      },
      {
        id: 'ipv6-ra-dhcpv6-d2', kind: 'order', level: 'beginner', concepts: ['net.ipv6'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/internals'],
        prompt: 'Put the messages of a stateful DHCPv6 exchange in order.',
        items: ['Solicit to ff02::1:2', 'Advertise from each server', 'Request naming the chosen server', 'Reply that commits the binding'],
        explanation: 'The client solicits by multicast, servers advertise an address, the client requests one server\'s offer by its server identifier, and the Reply commits it. Renew at T1 and Rebind at T2 come later.',
      },
      {
        id: 'ipv6-ra-dhcpv6-d3', kind: 'single', level: 'intermediate', concepts: ['net.ipv6'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/internals'],
        prompt: 'An RA has M=0 and O=0, an autonomous prefix and an RDNSS option. No DHCPv6 server exists. What does a NetworkManager client end up with?',
        options: [
          { text: 'A SLAAC address, the default route from the RA and DNS from RDNSS', correct: true },
          { text: 'An address but no DNS server, because DNS needs DHCPv6', misconception: 'RDNSS carries DNS servers inside the RA itself (RFC 8106), and NetworkManager uses it.' },
          { text: 'Nothing until a DHCPv6 server answers', misconception: 'With M and O both 0, the client does not use DHCPv6 at all. SLAAC and RDNSS give it everything.' },
        ],
        explanation: 'M=0, O=0 means SLAAC only. The address comes from the autonomous prefix, the route from the RA, and DNS from the RDNSS option.',
      },
      {
        id: 'ipv6-ra-dhcpv6-d4', kind: 'single', level: 'intermediate', concepts: ['net.ipv6', 'net.routing'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/internals'],
        prompt: 'dev02 got `2001:db8:30::18b8/128` from DHCPv6. Where does its route for the rest of 2001:db8:30::/64 come from?',
        options: [
          { text: 'From the router advertisement (the on-link prefix, proto ra)', correct: true },
          { text: 'From the DHCPv6 Reply, which carries the prefix length', misconception: 'DHCPv6 gives a bare address with no prefix length, which is why dhclient installs it as /128.' },
          { text: 'dhclient adds it from the range6 declaration', misconception: 'range6 is server configuration. The client never sees it.' },
        ],
        explanation: 'DHCPv6 addresses are /128 on the client. Both the on-link /64 route and the default route come from the RA, so a DHCPv6 network without RAs cannot route.',
      },
      {
        id: 'ipv6-ra-dhcpv6-d5', kind: 'single', level: 'advanced', concepts: ['net.ipv6'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/internals'],
        prompt: 'A Debian server uses ifupdown with `iface eth0 inet6 dhcp`. The RA on its link has M=0 and O=0. Does the server run DHCPv6?',
        options: [
          { text: 'Yes: ifupdown runs dhclient -6 whatever the RA flags say', correct: true },
          { text: 'No: it follows the flags and uses SLAAC only', misconception: 'NetworkManager, systemd-networkd and Windows follow the flags. ifupdown does not look at them.' },
          { text: 'Only after the RA sets O=1', misconception: 'The O flag affects clients that follow the flags. ifupdown starts dhclient -6 because the stanza says dhcp.' },
        ],
        explanation: 'ifupdown starts dhclient -6 because the stanza says `inet6 dhcp`. If the prefix is autonomous it will also get a SLAAC address unless you add `autoconf 0`.',
      },
    ],
  },
  {
    id: 'ipv6-diagnose',
    title: 'Diagnose an IPv6-only failure on a dual-stack network',
    why: 'Dual-stack hides IPv6 faults: browsers fall back to IPv4 and users see "slow" instead of "broken". You need to test each family on its own and read what the failure looks like.',
    teach: `
Work through the same layers as for IPv4, but test IPv6 **on its own**, and know the three things that are different.

1. **Force the family.** \`curl -6\` versus \`curl -4\`, \`ping -6\`, \`ssh -6\`. Browsers and curl use **Happy Eyeballs** (start IPv4 a fraction of a second after IPv6, 200 ms in curl, and use the winner), so "the website works" proves nothing about IPv6. ssh and many scripts try addresses one after the other with the full timeout each, so broken IPv6 shows up as slow logins there.
2. **Address and route**: \`ip -6 addr\` and \`ip -6 route\`. Only \`fe80::\` means no RA was received (or DHCPv6 failed). No default route means no RA.
3. **The neighbour**: \`ping -6\` the gateway and read \`ip -6 neigh\`. Neighbor Discovery is **ICMPv6**, so unlike ARP it passes through nftables. It shows as \`ct state untracked\`, so \`established,related\` does not let it in. A host whose input chain drops ICMPv6 is unreachable over IPv6. The fix is \`meta l4proto ipv6-icmp accept\` (or the RFC 4890 type list).
4. **The router**: \`net.ipv6.conf.all.forwarding\` is separate from \`net.ipv4.ip_forward\`. With IPv6 forwarding off, packets are dropped **silently**, so clients see a timeout, not an error.
5. **Read the error**: "Address unreachable" from a router means its Neighbor Solicitations for the target got no answer (host down, wrong address, or ICMPv6 dropped on the target). "Network is unreachable" locally means no route. Silence means forwarding off, a drop, or no return route.
`,
    example: {
      problem: 'From dev01, `curl -4 -I http://srv01.corp.lab/` works at once. `curl -6 -I http://srv01.corp.lab/` hangs, and `ping -6 2001:db8:20::10` prints:\n```\nFrom 2001:db8:20::1 icmp_seq=1 Destination unreachable: Address unreachable\n```',
      steps: [
        'The IPv4 test works, so the web server, DNS and the IPv4 path are fine. The fault is IPv6 only.',
        'An error comes back, so dev01 has a route and rtr01 forwards IPv6 (forwarding off would be silent).',
        '"Address unreachable" from 2001:db8:20::1, rtr01\'s address on the server network, means rtr01 sent Neighbor Solicitations for 2001:db8:20::10 and got no Neighbor Advertisement.',
        'srv01 is up (IPv4 works), so the likeliest cause is that srv01\'s input chain drops ICMPv6, which includes the solicitations. Check for `meta l4proto ipv6-icmp accept` in srv01\'s ruleset.',
      ],
      answer: 'srv01 is not answering Neighbor Discovery, most likely because its firewall drops ICMPv6. Allow ipv6-icmp in its input chain.',
    },
    drills: [
      {
        id: 'ipv6-diagnose-d1', kind: 'text', level: 'beginner', concepts: ['net.ipv6'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/troubleshoot'],
        prompt: 'Type the curl command that fetches only the headers of **http://srv01.corp.lab/** and is forced to use IPv6.',
        accept: [
          'curl -6 -I http://srv01.corp.lab/',
          /^curl\s+(-6\s+-I|-I\s+-6|-6I|-I6|--ipv6\s+(-I|--head)|(-I|--head)\s+--ipv6|-6\s+--head|--head\s+-6)\s+http:\/\/srv01\.corp\.lab\/?$/i,
        ], placeholder: 'command',
        explanation: '`-6` (or `--ipv6`) forces IPv6, and `-I` (or `--head`) asks for the headers only. Compare it with the same command using `-4`.',
      },
      {
        id: 'ipv6-diagnose-d2', kind: 'single', level: 'intermediate', concepts: ['net.ipv6', 'net.routing'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/troubleshoot'],
        prompt: 'IPv6 clients in VLAN 30 have global addresses and a default route, but every IPv6 connection beyond rtr01 times out with no error at all. IPv4 works. Which check comes first?',
        options: [
          { text: '`sysctl net.ipv6.conf.all.forwarding` on rtr01', correct: true },
          { text: '`sysctl net.ipv4.ip_forward` on rtr01', misconception: 'IPv4 works, so IPv4 forwarding is on. The IPv6 switch is separate.' },
          { text: 'radvd on rtr01', misconception: 'The clients have global addresses and a default route, so RAs are arriving.' },
          { text: 'The AAAA record for the destination', misconception: 'A missing AAAA record would make clients use IPv4, not time out over IPv6. And the timeout happens for every destination.' },
        ],
        explanation: 'Silence beyond the router for IPv6 only, with RAs working, fits IPv6 forwarding being off: Linux drops the packets without sending an error.',
      },
      {
        id: 'ipv6-diagnose-d3', kind: 'text', level: 'intermediate', concepts: ['net.ndp', 'fw.stateful'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/internals'],
        prompt: 'srv01\'s nftables input chain has `policy drop` and `ct state established,related accept`. Write the rule expression (without `nft add rule ...`) that lets Neighbor Discovery and other ICMPv6 in.',
        accept: ['meta l4proto ipv6-icmp accept', /^(meta\s+l4proto|ip6\s+nexthdr)\s+(ipv6-icmp|icmpv6|58)\s+(counter\s+)?accept$/], placeholder: 'rule',
        explanation: 'ND is ICMPv6 and appears as `ct state untracked`, so the established,related rule does not cover it. `meta l4proto ipv6-icmp accept` (protocol 58) lets it in.',
      },
      {
        id: 'ipv6-diagnose-d4', kind: 'single', level: 'intermediate', concepts: ['net.ipv6'], learn: ['lesson/ipv6/skills', 'lesson/ipv6/troubleshoot'],
        prompt: 'After srv01 got an AAAA record, `ssh srv01.corp.lab` takes over a minute before the password prompt appears, while the intranet site on srv01 opens normally in browsers. What explains both?',
        options: [
          { text: 'IPv6 to srv01 is broken; browsers fall back fast with Happy Eyeballs, ssh waits for the IPv6 attempt to time out', correct: true },
          { text: 'sshd is slow to start on srv01', misconception: 'The delay started with the AAAA record and only affects the client trying IPv6 first. sshd startup has nothing to do with it.' },
          { text: 'The AAAA record is wrong, so DNS lookups time out', misconception: 'A wrong AAAA record would also make browsers try a bad address first, which they hide the same way. The lookup itself does not time out.' },
        ],
        explanation: 'ssh tries the IPv6 address first and gives up only after the connect timeout, then uses IPv4. Browsers start IPv4 a fraction of a second in, which hides the fault. Confirm with `ssh -6` and `curl -6`.',
      },
    ],
  },
];
