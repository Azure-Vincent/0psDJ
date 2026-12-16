import type { Skill } from '../types';

// Core skills of the VLAN lesson. Lab: sw01 is a VLAN-aware Linux bridge (br0, ifupdown2).
// Access ports: swp1–swp4 VLAN 10 (office), swp5–swp6 VLAN 20 (servers; swp5 = rtr01 eth1,
// swp6 = srv01), swp8–swp9 VLAN 30 (dev; swp8 = dev01). swp7 is the trunk to rtr01 eth3
// (PVID 1 untagged, VLAN 30 tagged), where rtr01 has eth3.30 = 10.0.30.1/24.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'vlan-read-membership',
    title: 'Read bridge vlan show and tell access ports from trunks',
    why: '`bridge vlan show` is what the switch is really doing. Reading it correctly is how you confirm a port\'s VLAN before you blame the host, the router or DHCP.',
    teach: `
\`bridge vlan show\` lists, for each port, the VLANs it is a member of and two flags per VLAN:
- **PVID**: untagged frames that arrive on this port are put into this VLAN. A port has at most one PVID.
- **Egress Untagged**: frames of this VLAN leave this port **without** a tag. A VLAN listed without this flag leaves **tagged**.

From that, recognise the port type:
1. **Access port**: exactly one VLAN, marked \`PVID Egress Untagged\`. The host sends and receives ordinary untagged frames and never knows its VLAN. In ifupdown2 that's \`bridge-access 10\`.
2. **Trunk**: several VLANs. The tagged ones appear with no flags; at most one VLAN carries \`PVID Egress Untagged\`, the **native VLAN**. In ifupdown2: \`bridge-vids 30\` for the tagged list and \`bridge-pvid 1\` for the native VLAN.

A continuation line with only a VLAN number belongs to the port above it. So in
\`\`\`
swp7              1 PVID Egress Untagged
                  30
\`\`\`
swp7 carries VLAN 1 untagged (native) and VLAN 30 tagged.

What the membership also tells you: a tagged frame arriving for a VLAN the port is **not** a member of is dropped (ingress filtering), and an untagged frame on a port without a PVID is dropped too.

\`bridge vlan add dev swp7 vid 40\` changes membership at once, but only for the running system. The file /etc/network/interfaces, applied with \`ifreload -a\`, is what survives a reboot, so check both when something "fixed itself" and then broke again.
`,
    example: {
      problem: 'On sw01, what does each port do?\n```\n$ bridge vlan show\nport              vlan-id\nswp1              10 PVID Egress Untagged\nswp6              20 PVID Egress Untagged\nswp7              1 PVID Egress Untagged\n                  30\nswp9              30 PVID Egress Untagged\n```',
      steps: [
        'swp1 has one VLAN, 10, with PVID and Egress Untagged: an **access port** in VLAN 10 (office).',
        'swp6 is an access port in VLAN 20 (servers): srv01\'s port.',
        'swp7 has two VLANs: 1 as PVID and untagged, and 30 with no flags. It\'s a **trunk**: VLAN 30 tagged, VLAN 1 native.',
        'swp9 is an access port in VLAN 30. A host plugged in there is on the development network, whatever its own IP settings say.',
      ],
      answer: 'swp1, swp6 and swp9 are access ports in VLANs 10, 20 and 30; swp7 is the trunk to rtr01 carrying VLAN 30 tagged and VLAN 1 untagged.',
    },
    drills: [
      {
        id: 'vlan-read-membership-d1', kind: 'single', level: 'beginner', concepts: ['net.vlan'], learn: ['lesson/vlan/skills', 'lesson/vlan/internals'],
        prompt: '`bridge vlan show` prints `swp5   20 PVID Egress Untagged` and nothing else for swp5. What kind of port is it?',
        options: [
          { text: 'An access port in VLAN 20: frames go in and out untagged', correct: true },
          { text: 'A trunk carrying VLAN 20 tagged', misconception: '"Egress Untagged" means VLAN 20 leaves without a tag. A tagged VLAN is listed without that flag.' },
          { text: 'A trunk with native VLAN 20 and every other VLAN tagged', misconception: 'A port only carries the VLANs listed for it. swp5 lists one VLAN, so it carries one.' },
        ],
        explanation: 'One VLAN marked PVID and Egress Untagged is the signature of an access port (bridge-access 20).',
      },
      {
        id: 'vlan-read-membership-d2', kind: 'multi', level: 'intermediate', concepts: ['net.vlan'], learn: ['lesson/vlan/skills', 'lesson/vlan/internals'],
        prompt: 'swp7 shows `1 PVID Egress Untagged` and, on the next line, `30`. Which statements are true? Select all that apply.',
        options: [
          { text: 'Frames of VLAN 30 leave swp7 with an 802.1Q tag', correct: true },
          { text: 'An untagged frame arriving on swp7 is placed in VLAN 1', correct: true },
          { text: 'A frame tagged with VLAN 20 arriving on swp7 is dropped', correct: true },
          { text: 'Frames of VLAN 30 leave swp7 untagged', misconception: 'VLAN 30 has no Egress Untagged flag on swp7, so it leaves tagged. Only VLAN 1 leaves untagged.' },
        ],
        explanation: 'VLAN 30 is tagged, VLAN 1 is the PVID (native, untagged), and swp7 is not a member of VLAN 20, so ingress filtering drops a frame tagged 20.',
      },
      {
        id: 'vlan-read-membership-d3', kind: 'text', level: 'intermediate', concepts: ['net.vlan'], learn: ['lesson/vlan/skills', 'lesson/vlan/config'],
        prompt: 'A server plugged into swp9 belongs on the server network, VLAN 20. Which ifupdown2 line goes in swp9\'s `iface swp9` stanza?',
        accept: ['bridge-access 20'], placeholder: 'setting',
        explanation: '`bridge-access 20` makes swp9 a member of VLAN 20 only, with PVID 20 and untagged egress. Apply it with `ifreload -a`.',
      },
      {
        id: 'vlan-read-membership-d4', kind: 'text', level: 'intermediate', concepts: ['net.vlan'], learn: ['lesson/vlan/skills', 'lesson/vlan/deploy'],
        prompt: 'Type the command that adds VLAN **40** as a tagged VLAN to trunk port **swp7** on the running switch (not persistent).',
        accept: ['bridge vlan add dev swp7 vid 40', /^(sudo\s+)?bridge\s+vlan\s+add\s+(dev\s+swp7\s+vid\s+40|vid\s+40\s+dev\s+swp7)$/], placeholder: 'command',
        explanation: '`bridge vlan add dev swp7 vid 40` changes the running membership only. Add 40 to `bridge-vids` in /etc/network/interfaces too, or the change is lost at the next reboot or ifreload.',
      },
    ],
  },
  {
    id: 'vlan-frame-path',
    title: 'Follow a frame through the switch and say where it is tagged',
    why: 'Most VLAN puzzles come down to "where did this frame go, and did it carry a tag there?". Tracing it through ingress, forwarding and egress answers that for any port.',
    teach: `
A VLAN-aware bridge handles every frame in three stages.

1. **Ingress** (the frame arrives on a port):
   - untagged: it joins the port's **PVID** VLAN (dropped if the port has none);
   - tagged: it keeps its VLAN **if the port is a member** of that VLAN, and is dropped otherwise.
2. **Forwarding**: the bridge looks up the destination MAC in the **forwarding database of that VLAN only**. Each VLAN has its own table, learned from source MACs (\`bridge fdb show\` lists \`MAC dev PORT vlan N\`).
   - known MAC in this VLAN: send it to that one port;
   - broadcast, multicast or a MAC not known in this VLAN: **flood** it to every other port that is a member of the VLAN, never to ports outside it and never back out of the port it came in on.
3. **Egress**: the frame leaves **untagged** where the VLAN is marked Egress Untagged (access ports, a trunk's native VLAN) and **tagged** everywhere else.

So tags exist only on trunk links. A path from dev01 (VLAN 30) to srv01 (VLAN 20) has a tag on exactly one link: between sw01's trunk port swp7 and rtr01's eth3. Every host link is untagged, and the router, not the switch, moves the packet from VLAN 30 to VLAN 20.

Because forwarding tables are per VLAN, a MAC learned in VLAN 10 does not exist as far as VLAN 30 is concerned. That's the mechanism that keeps broadcast domains apart on one switch.
`,
    example: {
      problem: 'ws01 (swp1, VLAN 10) sends an ARP broadcast for 10.0.10.53. sw01\'s VLAN 10 members are swp1–swp4; swp7 carries only VLAN 1 and VLAN 30. Which ports does the frame leave from, and tagged or untagged?',
      steps: [
        'Ingress: the frame is untagged and swp1\'s PVID is 10, so it joins **VLAN 10**.',
        'Forwarding: the destination is the broadcast address, so it is flooded to every **other** member of VLAN 10: swp2, swp3 and swp4.',
        'swp7 is not a member of VLAN 10, so the frame does not go to rtr01\'s trunk. Ports in VLANs 20 and 30 don\'t get it either.',
        'Egress: on swp2–swp4 VLAN 10 is Egress Untagged, so the frame leaves **untagged**.',
      ],
      answer: 'Out of swp2, swp3 and swp4, untagged. No port outside VLAN 10 sees it.',
    },
    drills: [
      {
        id: 'vlan-frame-path-d1', kind: 'text', level: 'beginner', concepts: ['net.vlan'], learn: ['lesson/vlan/skills', 'lesson/vlan/internals'],
        prompt: 'An **untagged** frame arrives on trunk port swp7, whose membership is `1 PVID Egress Untagged` and `30`. Which VLAN is it placed in?',
        accept: ['1', 'vlan 1'], placeholder: 'VLAN ID',
        explanation: 'Untagged frames join the port\'s PVID. On swp7 that is VLAN 1, the native VLAN. Only frames tagged 30 go into VLAN 30.',
      },
      {
        id: 'vlan-frame-path-d2', kind: 'multi', level: 'intermediate', concepts: ['net.vlan', 'net.arp'], learn: ['lesson/vlan/skills', 'lesson/vlan/internals'],
        prompt: 'srv01 on swp6 (VLAN 20) sends an ARP broadcast. swp5 is rtr01\'s eth1 in VLAN 20, swp1 is in VLAN 10, swp8 in VLAN 30, and swp7 carries VLANs 1 and 30. Out of which ports does sw01 send it? Select all that apply.',
        options: [
          { text: 'swp5', correct: true },
          { text: 'swp1', misconception: 'swp1 is in VLAN 10. Broadcasts are flooded only within their own VLAN.' },
          { text: 'swp7', misconception: 'The trunk carries VLANs 1 and 30, not 20, so it is not a member of the frame\'s VLAN.' },
          { text: 'swp8', misconception: 'swp8 is in VLAN 30, a different broadcast domain.' },
          { text: 'swp6', misconception: 'A flooded frame is never sent back out of the port it arrived on.' },
        ],
        explanation: 'The frame joins VLAN 20 and is flooded to the other members of VLAN 20: only swp5 (rtr01 eth1).',
      },
      {
        id: 'vlan-frame-path-d3', kind: 'multi', level: 'intermediate', concepts: ['net.vlan', 'net.routing'], learn: ['lesson/vlan/skills', 'lesson/vlan/internals'],
        prompt: 'dev01 (swp8, VLAN 30) pings srv01 (swp6, VLAN 20) through rtr01 (trunk swp7 to eth3, access port swp5 to eth1). On which links does the echo request carry an 802.1Q tag? Select all that apply.',
        options: [
          { text: 'sw01 swp7 to rtr01 eth3', correct: true },
          { text: 'dev01 to sw01 swp8', misconception: 'swp8 is an access port. dev01 sends ordinary untagged frames and the switch assigns the VLAN.' },
          { text: 'rtr01 eth1 to sw01 swp5', misconception: 'eth1 sits on an access port in VLAN 20, so it sends untagged frames.' },
          { text: 'sw01 swp6 to srv01', misconception: 'swp6 is an access port: VLAN 20 leaves it untagged.' },
        ],
        explanation: 'Tags exist only on trunk links. The only trunk on this path is swp7 to eth3, where VLAN 30 is tagged so rtr01 can hand the frame to eth3.30.',
      },
      {
        id: 'vlan-frame-path-d4', kind: 'single', level: 'advanced', concepts: ['net.vlan'], learn: ['lesson/vlan/skills', 'lesson/vlan/internals'],
        prompt: '`bridge fdb show` lists `52:54:00:d4:00:19 dev swp1 vlan 10 master br0` and no other entry for that MAC. A frame addressed to 52:54:00:d4:00:19 arrives in **VLAN 30**. What does sw01 do with it?',
        options: [
          { text: 'Floods it to the other members of VLAN 30, because that MAC is unknown in VLAN 30\'s table', correct: true },
          { text: 'Sends it out of swp1', misconception: 'The forwarding database is per VLAN. The entry on swp1 belongs to VLAN 10 and is not used for a VLAN 30 frame.' },
          { text: 'Rewrites it into VLAN 10 and delivers it', misconception: 'A switch never moves frames between VLANs. Only a router connects them.' },
        ],
        explanation: 'Lookups happen in the table of the frame\'s own VLAN. An unknown destination is flooded within that VLAN, so the frame never reaches swp1.',
      },
    ],
  },
  {
    id: 'vlan-decode-tag',
    title: 'Decode an 802.1Q tag from a capture',
    why: 'When you need proof of which VLAN a frame was in, the tag on the wire is the evidence. You will read it in tcpdump -e output, in Wireshark, and sometimes as raw hex.',
    teach: `
An 802.1Q tag is 4 bytes inserted after the source MAC:

\`\`\`
| dst MAC (6) | src MAC (6) | TPID 0x8100 (2) | TCI (2) | EtherType (2) | payload ...
\`\`\`

- **TPID** is always 0x8100 and says "a tag follows".
- **TCI** (tag control information) is 16 bits: **PCP** (priority, 3 bits), **DEI** (1 bit), and the **VID** (VLAN ID, 12 bits).
- Then comes the real EtherType, such as 0x0800 for IPv4.

To decode a TCI written in hex, such as 0x601E:
1. The **VID** is the last 12 bits, which is the last **three hex digits**: 0x01E. Convert to decimal: 1 × 16 + 14 = **30**.
2. The first hex digit holds PCP and DEI: 6 = binary 0110. The first three bits (011) are the **PCP**: 3. The last bit (0) is DEI.
3. Read the next two bytes as the EtherType of the payload.

Why 12 bits matters: VIDs run from 0 to 4095, and 0 and 4095 are reserved, so usable VLANs are **1 to 4094**. The 4 extra bytes also raise the maximum frame size on a trunk from 1518 to 1522 bytes.

In practice tcpdump decodes this for you when you add \`-e\` (print the Ethernet header):
\`\`\`
52:54:00:e7:00:1e > 52:54:00:a1:00:04, ethertype 802.1Q (0x8100), vlan 30, p 0, ethertype IPv4 (0x0800), IP 10.0.30.25 > 10.0.20.10: ICMP echo request
\`\`\`
\`vlan 30\` is the VID, \`p 0\` the priority. Capture on the trunk's parent interface (eth3, not eth3.30) to see tags: a sub-interface has already removed them.
`,
    example: {
      problem: 'A hex dump of a frame on the trunk shows these bytes right after the two MAC addresses: `81 00 a0 64 08 00`. Decode them.',
      steps: [
        '`81 00` is the TPID 0x8100: the frame is 802.1Q-tagged.',
        '`a0 64` is the TCI, 0xA064. The VID is the last three hex digits, 0x064 = 6 × 16 + 4 = **100**.',
        'The first hex digit, A, is binary 1010. Its first three bits, 101, give **PCP 5**; the last bit, 0, is DEI.',
        '`08 00` is the EtherType of the payload: IPv4.',
      ],
      answer: 'A tagged IPv4 frame in VLAN 100 with priority 5.',
    },
    drills: [
      {
        id: 'vlan-decode-tag-d1', kind: 'text', level: 'beginner', concepts: ['net.vlan'], learn: ['lesson/vlan/skills', 'lesson/vlan/deploy'],
        prompt: '`tcpdump -e -n` on a hypervisor\'s trunk interface prints this line. Which VLAN is the frame in?',
        exhibit: '52:54:00:c3:00:0f > 52:54:00:c3:00:1e, ethertype 802.1Q (0x8100), vlan 20, p 0, ethertype IPv4 (0x0800), IP 10.0.20.15 > 10.0.20.30: ICMP echo request',
        accept: ['20', 'vlan 20'], placeholder: 'VLAN ID',
        explanation: 'tcpdump -e prints the decoded tag after the TPID: `vlan 20` is the VID and `p 0` the priority.',
      },
      {
        id: 'vlan-decode-tag-d2', kind: 'text', level: 'intermediate', concepts: ['net.vlan'], learn: ['lesson/vlan/skills', 'lesson/vlan/internals'],
        prompt: 'The TCI of a tagged frame is **0x0028**. Which VLAN ID does it carry? (decimal)',
        accept: ['40'], placeholder: 'VLAN ID',
        explanation: 'The VID is the last 12 bits: the last three hex digits, 0x028 = 2 × 16 + 8 = 40.',
      },
      {
        id: 'vlan-decode-tag-d3', kind: 'text', level: 'intermediate', concepts: ['net.vlan'], learn: ['lesson/vlan/skills', 'lesson/vlan/internals'],
        prompt: 'The TCI of a voice frame is **0xA0C8**. Which VLAN ID does it carry? (decimal)',
        accept: ['200'], placeholder: 'VLAN ID',
        explanation: 'Last three hex digits: 0x0C8 = 12 × 16 + 8 = 200. (The first digit, A = 1010, gives PCP 5, a typical voice priority.)',
      },
      {
        id: 'vlan-decode-tag-d4', kind: 'text', level: 'advanced', concepts: ['net.vlan'], learn: ['lesson/vlan/skills', 'lesson/vlan/internals'],
        prompt: 'Same frame, TCI **0xA0C8**. What is its priority (PCP) value? (decimal)',
        accept: ['5'], placeholder: 'number',
        explanation: 'The PCP is the top 3 bits. The first hex digit A is 1010 in binary; its first three bits, 101, are 5. The fourth bit (0) is DEI.',
      },
      {
        id: 'vlan-decode-tag-d5', kind: 'text', level: 'beginner', concepts: ['net.vlan'], learn: ['lesson/vlan/skills', 'lesson/vlan/internals'],
        prompt: 'How many VLAN IDs can you actually use for VLANs?',
        accept: ['4094'], placeholder: 'number',
        explanation: '12 bits give 4096 values (0–4095). 0 and 4095 are reserved, leaving 1–4094: 4094 usable IDs.',
      },
    ],
  },
  {
    id: 'vlan-subinterfaces',
    title: 'Add a routed VLAN with a sub-interface on the router',
    why: 'Router-on-a-stick is how one router serves many VLANs over a single trunk. Adding a VLAN, or checking an existing one, means getting the switch and the router to agree on the VLAN ID.',
    teach: `
A Linux host on a trunk hands each tagged VLAN to its own **sub-interface**. \`eth3.30\` receives frames tagged 30 on eth3 with the tag removed, and adds the tag to everything it sends. Untagged frames on the trunk go to eth3 itself.

To add a routed VLAN, say VLAN 40 for 10.0.40.0/24:
1. **On the router**, create the sub-interface and give it the gateway address:
   \`ip link add link eth3 name eth3.40 type vlan id 40\`
   \`ip addr add 10.0.40.1/24 dev eth3.40\`
   \`ip link set eth3.40 up\`
   For a persistent setup, write an \`auto eth3.40\` / \`iface eth3.40 inet static\` stanza with \`address 10.0.40.1/24\` in /etc/network/interfaces. Debian takes the VLAN ID from the name.
2. **On the switch**, carry VLAN 40 tagged on the trunk to the router (add 40 to swp7's \`bridge-vids\`) and put the hosts' ports in VLAN 40 (\`bridge-access 40\`).
3. **On the hosts**, use 10.0.40.1 as the default gateway. They need no VLAN configuration: their access ports handle it.
4. **Between VLANs**, the router routes (ip_forward = 1), so its forward chain decides what VLAN 40 may reach.

To check: \`ip -d link show eth3.40\` must say \`vlan protocol 802.1Q id 40\`. The **name** is only a label; the \`id\` is what the kernel matches against the tag. A sub-interface called eth3.30 created with \`id 3\` ignores frames tagged 30, and the whole VLAN loses its gateway while everything on the router looks normal.

\`tcpdump -e -n -i eth3\` on the parent shows the tags in both directions, which proves whether the switch and the router use the same number.
`,
    example: {
      problem: 'Hosts in VLAN 30 can\'t reach 10.0.30.1. On rtr01:\n```\n$ ip -d link show eth3.30\n6: eth3.30@eth3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 ...\n    vlan protocol 802.1Q id 3 <REORDER_HDR>\n```\nWhat is wrong and how do you fix it?',
      steps: [
        'The interface is UP and LOWER_UP, so the link itself is fine.',
        'The detail line says **id 3**, but sw01 tags the development VLAN as 30. Frames tagged 30 match no sub-interface on rtr01.',
        'The name eth3.30 suggests VLAN 30, but the kernel uses the id, not the name.',
        'Delete and recreate it: `ip link del eth3.30`, then `ip link add link eth3 name eth3.30 type vlan id 30`, add 10.0.30.1/24 and set it up. Check the persistent stanza so a reboot doesn\'t bring the mistake back.',
      ],
      answer: 'The sub-interface tags with VLAN 3 instead of 30. Recreate it with id 30 and fix its saved configuration.',
    },
    drills: [
      {
        id: 'vlan-subinterfaces-d1', kind: 'text', level: 'beginner', concepts: ['net.vlan'], learn: ['lesson/vlan/skills', 'lesson/vlan/deploy'],
        prompt: 'Write the iproute2 command that gives the sub-interface **eth3.40** the address **10.0.40.1/24**.',
        accept: [
          'ip addr add 10.0.40.1/24 dev eth3.40',
          /^(sudo\s+)?ip\s+(-4\s+)?(a|addr|address)\s+add\s+10\.0\.40\.1\/24\s+dev\s+eth3\.40$/,
          /^(sudo\s+)?ip\s+(-4\s+)?(a|addr|address)\s+add\s+dev\s+eth3\.40\s+10\.0\.40\.1\/24$/,
        ],
        placeholder: 'command',
        explanation: '`ip addr add 10.0.40.1/24 dev eth3.40` sets the VLAN\'s gateway address. Bring the interface up with `ip link set eth3.40 up`.',
      },
      {
        id: 'vlan-subinterfaces-d2', kind: 'text', level: 'intermediate', concepts: ['net.vlan'], learn: ['lesson/vlan/skills', 'lesson/vlan/deploy'],
        prompt: 'Write the `iface` line that starts a persistent stanza in /etc/network/interfaces for the sub-interface **eth3.40** with a static address.',
        accept: ['iface eth3.40 inet static'], placeholder: 'iface ...',
        explanation: '`iface eth3.40 inet static`, followed by `address 10.0.40.1/24` (and `auto eth3.40` above it). Debian derives VLAN 40 on eth3 from the name.',
      },
      {
        id: 'vlan-subinterfaces-d3', kind: 'single', level: 'intermediate', concepts: ['net.vlan'], learn: ['lesson/vlan/skills', 'lesson/vlan/troubleshoot'],
        prompt: 'Which command shows the VLAN ID that the sub-interface eth3.30 **really** uses?',
        options: [
          { text: 'ip -d link show eth3.30', correct: true },
          { text: 'ip -br link', misconception: 'The brief view shows the name (eth3.30@eth3), and the name is only a label. The VLAN ID is in the detailed output.' },
          { text: 'bridge vlan show', misconception: 'That runs on the switch and shows port membership. rtr01\'s sub-interfaces are not bridge ports.' },
        ],
        explanation: '`-d` (details) prints `vlan protocol 802.1Q id N`. That id, not the interface name, is what the kernel matches against the tag.',
      },
      {
        id: 'vlan-subinterfaces-d4', kind: 'multi', level: 'advanced', concepts: ['net.vlan', 'net.routing'], learn: ['lesson/vlan/skills', 'lesson/vlan/deploy'],
        prompt: 'A new VLAN 40 (10.0.40.0/24) must reach srv01 through rtr01, router-on-a-stick on eth3. Which pieces are required? Select all that apply.',
        options: [
          { text: 'eth3.40 on rtr01 with 10.0.40.1/24', correct: true },
          { text: 'VLAN 40 carried tagged on swp7, the trunk to rtr01', correct: true },
          { text: 'The hosts\' switch ports set to bridge-access 40', correct: true },
          { text: 'The hosts\' default gateway set to 10.0.40.1', correct: true },
          { text: 'VLAN 40 tagging configured on each host\'s network card', misconception: 'Hosts sit on access ports and send untagged frames. Only trunk endpoints (the router, hypervisors) configure tags.' },
          { text: 'A second cable from sw01 to rtr01 for the new VLAN', misconception: 'The trunk carries many VLANs over one cable. That is the point of router-on-a-stick.' },
        ],
        explanation: 'The router needs a sub-interface with the gateway address, the trunk must carry the VLAN, the hosts\' ports must be in it, and the hosts must use the new gateway. Then the forward chain decides what VLAN 40 may reach.',
      },
    ],
  },
  {
    id: 'vlan-diagnose',
    title: 'Diagnose a VLAN fault from its symptoms',
    why: 'VLAN faults look like "link up, address right, nothing works". The pattern of who can and cannot talk tells you which of the few usual mistakes you have, before you touch any configuration.',
    teach: `
Start from the pattern of what works. Each common mistake leaves a different one:

| What you see | Likely cause |
|---|---|
| One host can't ARP its gateway; its neighbours in the same subnet work | its **access port is in the wrong VLAN** |
| A host gets an address from another VLAN's subnet via DHCP | its access port is in that other VLAN |
| A whole VLAN reaches itself but not its gateway; other VLANs fine | the VLAN is **missing from the trunk**, or the router's **sub-interface ID is wrong** |
| Tagged frames arrive on the router's trunk interface but the router never answers | the **sub-interface ID** doesn't match |
| It worked until the switch rebooted | the fix was made at **runtime only** |

Then confirm layer 2 before you look at routing, in this order:
1. \`ip neigh\` on the host after pinging the gateway: FAILED means the ARP request got no answer.
2. \`bridge fdb show\` on the switch: the VLAN the host's MAC was **really** learned in. Compare with the plan.
3. \`bridge vlan show\` on the switch: the port's PVID, and whether the trunk carries the VLAN.
4. \`tcpdump -e -n -i eth3\` on the router: do frames tagged with that VLAN arrive, and do replies leave?
5. \`ip -d link show\` on the router: the sub-interface's real VLAN ID.
6. Compare \`bridge vlan show\` with /etc/network/interfaces: is the running state saved?

Why does the "who works" pattern point so precisely? Hosts in the same VLAN reach each other through the switch alone. If they can, the access ports agree with each other, and the break must be on the way to the router: the trunk or the sub-interface.
`,
    example: {
      problem: 'A new PC on swp3 should be in the office network (VLAN 10), but `ip -4 addr` shows 10.0.30.112, handed out by DHCP. On sw01:\n```\n$ bridge vlan show dev swp3\nport              vlan-id\nswp3              30 PVID Egress Untagged\n```',
      steps: [
        'The PC got an address from the 10.0.30.0/24 pool, which is VLAN 30\'s. Its DHCP request was relayed from VLAN 30, so its port must be in VLAN 30.',
        '`bridge vlan show` confirms it: swp3 is an access port with PVID 30.',
        'The PC\'s own configuration is fine (it uses DHCP). The port is wrong.',
        'Set `bridge-access 10` in swp3\'s stanza in /etc/network/interfaces, run `ifreload -a`, and renew the lease on the PC so it gets an office address.',
      ],
      answer: 'swp3 is in VLAN 30. Change it to bridge-access 10, apply and save it, then renew the PC\'s lease.',
    },
    drills: [
      {
        id: 'vlan-diagnose-d1', kind: 'text', level: 'beginner', concepts: ['net.vlan'], learn: ['lesson/vlan/skills', 'lesson/vlan/troubleshoot'],
        prompt: 'On sw01, type the command that shows in which VLAN (and on which port) each host\'s MAC address was learned.',
        accept: ['bridge fdb show', /^(sudo\s+)?bridge\s+fdb(\s+show)?(\s+(dev|br|vlan)\s+\S+)*(\s*\|\s*grep\s+.+)?$/], placeholder: 'command',
        explanation: '`bridge fdb show` lists lines such as `52:54:00:d4:00:19 dev swp1 vlan 10 master br0`: the MAC, the port and the VLAN it was learned in.',
      },
      {
        id: 'vlan-diagnose-d2', kind: 'single', level: 'beginner', concepts: ['net.vlan'], learn: ['lesson/vlan/skills', 'lesson/vlan/troubleshoot'],
        prompt: 'Yesterday you fixed swp4\'s VLAN with `bridge vlan add`. After last night\'s reboot of sw01, the host on swp4 is cut off again. Why?',
        options: [
          { text: 'The fix was only in the running configuration; /etc/network/interfaces still has the old VLAN', correct: true },
          { text: 'The host\'s lease expired', misconception: 'A lease problem would not depend on the switch rebooting. The port\'s VLAN went back to the saved setting.' },
          { text: 'MAC learning was reset by the reboot', misconception: 'The forwarding database is relearned within seconds of traffic. It does not change which VLAN a port is in.' },
        ],
        explanation: 'bridge vlan add changes only the running state. At boot (or ifreload) the switch applies /etc/network/interfaces, so the fix must be saved there.',
      },
      {
        id: 'vlan-diagnose-d3', kind: 'order', level: 'intermediate', concepts: ['net.vlan', 'net.arp'], learn: ['lesson/vlan/skills', 'lesson/vlan/troubleshoot'],
        prompt: 'A host is "up but nothing works". Put these checks in order: go from the host out to the router, and on each device first look at what the traffic actually did, then at the configuration that explains it.',
        items: [
          'ping the gateway, then ip neigh on the host',
          'bridge fdb show on the switch: which VLAN was the MAC learned in?',
          'bridge vlan show on the switch: PVID of the port, VLANs on the trunk',
          'tcpdump -e -n -i eth3 on the router: do tagged frames arrive?',
          'ip -d link show on the router: the sub-interface\'s VLAN ID',
        ],
        explanation: 'Confirm the ARP failure first, then where the switch placed the host, then whether the VLAN reaches the router, and finally whether the router uses the same VLAN ID.',
      },
      {
        id: 'vlan-diagnose-d4', kind: 'single', level: 'advanced', concepts: ['net.vlan', 'net.arp'], learn: ['lesson/vlan/skills', 'lesson/vlan/troubleshoot'],
        prompt: 'No host in VLAN 30 can reach 10.0.30.1. On rtr01, `tcpdump -e -n -i eth3` shows `ethertype 802.1Q (0x8100), vlan 30, … ARP, Request who-has 10.0.30.1` arriving repeatedly, with no reply. Where is the fault?',
        options: [
          { text: 'On rtr01: no sub-interface with VLAN ID 30 (wrong id or missing), so the tagged requests reach no interface that holds 10.0.30.1', correct: true },
          { text: 'VLAN 30 is missing from the trunk on sw01', misconception: 'Frames tagged 30 do arrive on eth3, so the trunk carries VLAN 30.' },
          { text: 'The hosts\' access ports are in the wrong VLAN', misconception: 'The requests arrive tagged 30 from the switch, so the hosts are in VLAN 30 as planned.' },
        ],
        explanation: 'The capture proves the switch side works. The router receives VLAN 30 but does not answer, so check `ip -d link show` for a sub-interface with id 30.',
      },
    ],
  },
];
