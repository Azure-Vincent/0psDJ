import type { Skill } from '../types';

// Core skills of the IP networking lesson. Lab addresses: ws01 10.0.10.25/24, gateway rtr01
// 10.0.10.1 (and 10.0.20.1 on the server network), srv01 10.0.20.10/24, ns1 10.0.10.53.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'ipnet-network-range',
    title: 'Work out the network, broadcast and host range from an address and prefix',
    why: 'Nearly every routing, firewall and DHCP question starts here. If you can\'t say which addresses belong to a network, you can\'t tell whether a host is on the right one.',
    teach: `
The prefix length tells you how many of the 32 bits are the network part. Everything you need follows from one number: the **block size**, which is how many addresses the network holds.

1. Count the host bits: 32 minus the prefix. A /26 has 6 host bits.
2. The block size is 2 to the power of the host bits. 2⁶ = 64.
3. Networks start at multiples of the block size, in the octet where the prefix ends. For a /26 that's the last octet: .0, .64, .128, .192.
4. Find the block your address falls into. Its first address is the **network address** and its last is the **broadcast address**.
5. The usable **host range** is everything in between: block size minus 2.

Why minus 2? The network address names the network itself and the broadcast address reaches every host on it, so neither can be given to a machine.

When the prefix ends in the third octet (say /22), do the same thing one octet earlier: the block size of 2^(32−22) = 1024 addresses is 4 values of the third octet, so networks start at third-octet multiples of 4.
`,
    example: {
      problem: 'Find the network, broadcast and usable hosts for **172.16.5.130/26**.',
      steps: [
        'Host bits: 32 − 26 = **6**.',
        'Block size: 2⁶ = **64**. A /26 ends in the last octet, so the blocks there are .0, .64, .128 and .192.',
        '130 falls in the block that starts at 128 (128 ≤ 130 < 192).',
        'Network address: **172.16.5.128**. Broadcast: the last address before the next block, 192 − 1 = **172.16.5.191**.',
        'Usable hosts: .129 to .190, which is 64 − 2 = **62** addresses.',
      ],
      answer: 'Network 172.16.5.128/26, broadcast 172.16.5.191, hosts 172.16.5.129–172.16.5.190 (62 usable).',
    },
    drills: [
      {
        id: 'ipnet-network-range-d1', kind: 'text', level: 'beginner', concepts: ['net.cidr'], learn: ['lesson/ipnet/skills'],
        prompt: 'What is the network address of **192.168.4.77/27**?',
        accept: ['192.168.4.64', '192.168.4.64/27'], placeholder: 'a.b.c.d',
        explanation: '/27 leaves 5 host bits, so blocks of 32 in the last octet: .0, .32, .64, .96. 77 falls in the block starting at 64, so the network is 192.168.4.64.',
      },
      {
        id: 'ipnet-network-range-d2', kind: 'text', level: 'beginner', concepts: ['net.cidr'], learn: ['lesson/ipnet/skills'],
        prompt: 'What is the broadcast address of **10.0.20.10/24**?',
        accept: ['10.0.20.255'], placeholder: 'a.b.c.d',
        explanation: 'A /24 keeps the first three octets as the network, so the block is the whole last octet: 10.0.20.0 to 10.0.20.255. The broadcast is the last address, 10.0.20.255.',
      },
      {
        id: 'ipnet-network-range-d3', kind: 'text', level: 'beginner', concepts: ['net.cidr'], learn: ['lesson/ipnet/skills'],
        prompt: 'How many usable host addresses does a **/28** network have?',
        accept: ['14'], placeholder: 'number',
        explanation: '32 − 28 = 4 host bits, so 2⁴ = 16 addresses. Take away the network and broadcast addresses and 14 are left for hosts.',
      },
      {
        id: 'ipnet-network-range-d4', kind: 'single', level: 'intermediate', concepts: ['net.cidr'], learn: ['lesson/ipnet/skills'],
        prompt: 'Which network contains **10.1.6.200/22**?',
        options: [
          { text: '10.1.4.0/22', correct: true },
          { text: '10.1.6.0/22', misconception: 'A /22 block spans 4 values of the third octet, and blocks start at multiples of 4 (0, 4, 8 …). 6 is not a multiple of 4.' },
          { text: '10.1.0.0/22', misconception: '10.1.0.0/22 covers third octets 0–3. The address has 6 in the third octet.' },
          { text: '10.1.6.192/22', misconception: 'That is the answer for a /26. With /22 the prefix ends in the third octet, so the last octet is all host bits.' },
        ],
        explanation: '/22 leaves 10 host bits: 1024 addresses, which is 4 values of the third octet. Blocks start at third-octet multiples of 4: 0, 4, 8 … 6 falls in the block 4–7, so the network is 10.1.4.0/22 (broadcast 10.1.7.255).',
      },
    ],
  },
  {
    id: 'ipnet-same-subnet',
    title: 'Decide whether a destination is on your own subnet',
    why: 'This one decision is what a host makes before every packet: send it straight to the destination, or hand it to the gateway. A wrong prefix on one machine breaks exactly this decision.',
    teach: `
A host compares the destination with **its own** address and prefix, not the destination's. The question it asks is: "If I apply my prefix to the destination, do I get my own network?"

1. Work out your own network (the previous skill).
2. Check whether the destination falls inside that range.
3. Inside: the destination is **on-link**, so the host ARPs for it and sends directly.
4. Outside: the host sends to its **default gateway** instead.

Notice that only the sender's prefix matters here. That's why a single host with a wrong mask can misbehave while everyone else is fine: its idea of "local" is different from everyone else's.
`,
    example: {
      problem: 'ws01 is **10.0.10.25/24**. Does it send directly to **10.0.20.10**, or to the gateway?',
      steps: [
        'ws01\'s network: /24 keeps three octets, so **10.0.10.0/24**, which covers 10.0.10.0 to 10.0.10.255.',
        'Is 10.0.20.10 in that range? The third octet is 20, not 10, so **no**.',
        'So 10.0.20.10 is not on-link for ws01. It sends the packet to its default gateway, 10.0.10.1 (rtr01).',
        'Now imagine ws01 was misconfigured as /16. Its network would be 10.0.0.0/16, which **does** include 10.0.20.10. It would ARP for 10.0.20.10 directly, nobody on the office network would answer, and the connection would fail.',
      ],
      answer: 'Different subnet: ws01 sends it to the gateway 10.0.10.1. With a /16 mask it would wrongly treat it as local.',
    },
    drills: [
      {
        id: 'ipnet-same-subnet-d1', kind: 'single', level: 'beginner', concepts: ['net.cidr', 'net.routing'], learn: ['lesson/ipnet/skills'],
        prompt: 'A host is **192.168.1.10/24**. Is **192.168.1.200** on its subnet?',
        options: [
          { text: 'Yes: it sends directly', correct: true },
          { text: 'No: it sends to the gateway', misconception: '192.168.1.0/24 covers 192.168.1.0 to 192.168.1.255, and 200 is in that range.' },
        ],
        explanation: 'With /24 the network is 192.168.1.0/24 (.0 to .255). 192.168.1.200 is inside, so the host ARPs for it and sends directly.',
      },
      {
        id: 'ipnet-same-subnet-d2', kind: 'single', level: 'beginner', concepts: ['net.cidr', 'net.routing'], learn: ['lesson/ipnet/skills'],
        prompt: 'A host is **10.0.30.40/25**. Is **10.0.30.130** on its subnet?',
        options: [
          { text: 'Yes: it sends directly', misconception: 'A /25 splits the last octet into two halves: .0–.127 and .128–.255. The host is in the first half and the destination in the second.' },
          { text: 'No: it sends to the gateway', correct: true },
        ],
        explanation: '/25 means blocks of 128 in the last octet. 40 is in 10.0.30.0/25 (.0–.127); 130 is in 10.0.30.128/25. Different networks, so the packet goes to the gateway.',
      },
      {
        id: 'ipnet-same-subnet-d3', kind: 'single', level: 'intermediate', concepts: ['net.cidr', 'net.arp'], learn: ['lesson/ipnet/skills', 'lesson/ipnet/troubleshoot'],
        prompt: 'ws01 was set to **10.0.10.25/16** by mistake (the real network is /24). alice tries to reach srv01 at 10.0.20.10. What does ws01 do?',
        options: [
          { text: 'ARPs for 10.0.20.10 on the office network, gets no reply, and the connection fails', correct: true },
          { text: 'Sends the packet to rtr01, which forwards it as normal', misconception: 'With /16, ws01 believes 10.0.20.10 is on its own network, so it never uses the gateway for it.' },
          { text: 'Nothing changes: the mask only matters on the router', misconception: 'Every host applies its own prefix to decide what is local. The router\'s configuration does not fix the host\'s decision.' },
        ],
        explanation: 'With a /16, ws01 thinks 10.0.0.0–10.0.255.255 is local. It ARPs for 10.0.20.10 on the office LAN, where srv01 is not, so nobody answers. Addresses really on 10.0.10.0/24 still work, which is why this fault looks partial.',
      },
    ],
  },
  {
    id: 'ipnet-route-lookup',
    title: 'Pick the route a packet will use (longest prefix match)',
    why: 'When a host or router has several routes, you need to predict which one wins to explain where traffic goes, and to spot the route that is missing or wrong.',
    teach: `
The kernel compares the destination against every route in the table and keeps the ones that match. Then it picks the **most specific** match, the one with the **longest prefix**. That's the **longest prefix match** rule.

1. List the routes whose network contains the destination. The **default route** (0.0.0.0/0) matches everything, so it is always on the list.
2. Of those, take the longest prefix: a /24 beats a /16, and anything beats /0.
3. That route gives the next hop (\`via\` an address) and the interface (\`dev\`). A route without \`via\` means "deliver directly on that interface".

You don't have to work it out by hand on a live system: \`ip route get ADDRESS\` prints the decision. But knowing the rule is how you predict what a route change will do before you make it.
`,
    example: {
      problem: 'A router has these routes. Where does it send a packet for **10.0.20.77**?\n```\ndefault via 203.0.113.1 dev eth2\n10.0.0.0/16 via 10.0.10.254 dev eth0\n10.0.20.0/24 dev eth1\n```',
      steps: [
        'Check each route: the default matches everything. 10.0.0.0/16 covers 10.0.0.0–10.0.255.255, so it matches. 10.0.20.0/24 covers 10.0.20.0–10.0.20.255, so it matches too.',
        'Three matches. Compare prefix lengths: /0, /16 and /24.',
        'The longest is **/24**, so 10.0.20.0/24 wins.',
        'That route has no `via`, so the destination is directly connected on eth1: the router ARPs for 10.0.20.77 on eth1 and delivers it.',
      ],
      answer: 'The 10.0.20.0/24 route: delivered directly out of eth1.',
    },
    drills: [
      {
        id: 'ipnet-route-lookup-d1', kind: 'single', level: 'beginner', concepts: ['net.routing'], learn: ['lesson/ipnet/skills'],
        prompt: 'Using the same three routes as the worked example, which route does a packet for **10.0.99.5** use?',
        exhibit: 'default via 203.0.113.1 dev eth2\n10.0.0.0/16 via 10.0.10.254 dev eth0\n10.0.20.0/24 dev eth1',
        options: [
          { text: '10.0.0.0/16 via 10.0.10.254', correct: true },
          { text: '10.0.20.0/24 dev eth1', misconception: '10.0.20.0/24 only covers 10.0.20.x. The destination is 10.0.99.5.' },
          { text: 'default via 203.0.113.1', misconception: 'The default matches, but 10.0.0.0/16 also matches and is more specific (/16 beats /0).' },
        ],
        explanation: 'Matches: default (/0) and 10.0.0.0/16. The /24 does not match 10.0.99.5. The longest matching prefix is /16, so the packet goes to 10.0.10.254.',
      },
      {
        id: 'ipnet-route-lookup-d2', kind: 'single', level: 'beginner', concepts: ['net.routing'], learn: ['lesson/ipnet/skills'],
        prompt: 'Same routes again. Where does a packet for **8.8.8.8** go?',
        exhibit: 'default via 203.0.113.1 dev eth2\n10.0.0.0/16 via 10.0.10.254 dev eth0\n10.0.20.0/24 dev eth1',
        options: [
          { text: 'To 203.0.113.1 out of eth2', correct: true },
          { text: 'Nowhere: no route matches', misconception: 'The default route 0.0.0.0/0 matches every destination.' },
          { text: 'To 10.0.10.254 out of eth0', misconception: '10.0.0.0/16 only covers addresses starting 10.0.' },
        ],
        explanation: 'Only the default route matches 8.8.8.8, so it wins: next hop 203.0.113.1 on eth2.',
      },
      {
        id: 'ipnet-route-lookup-d3', kind: 'text', level: 'intermediate', concepts: ['net.routing'], learn: ['lesson/ipnet/skills', 'lesson/ipnet/operate'],
        prompt: 'On ws01, type the command that shows which route, next hop and source address the kernel would use for **10.0.20.10**.',
        accept: [/^(sudo\s+)?ip\s+(-4\s+)?r(o(u(te?)?)?)?\s+get\s+10\.0\.20\.10$/], placeholder: 'command',
        explanation: '`ip route get 10.0.20.10` runs the real lookup and prints the result, for example `10.0.20.10 via 10.0.10.1 dev eth0 src 10.0.10.25`. It is the quickest way to check the routing decision instead of reasoning it out.',
      },
      {
        id: 'ipnet-route-lookup-d4', kind: 'single', level: 'intermediate', concepts: ['net.routing'], learn: ['lesson/ipnet/skills'],
        prompt: 'A host has a default route via 10.0.10.1 and you add `10.0.20.0/24 via 10.0.10.254`. What happens to traffic for 10.0.20.10?',
        options: [
          { text: 'It now goes to 10.0.10.254, because /24 is more specific than the default', correct: true },
          { text: 'It still goes to 10.0.10.1, because the default route was there first', misconception: 'Route order and age do not matter. The longest matching prefix always wins.' },
          { text: 'It is split between both gateways', misconception: 'Longest prefix match picks one route. Load-sharing needs multipath routes with the same prefix.' },
        ],
        explanation: 'Both routes match 10.0.20.10, and /24 is longer than /0, so the new route wins. Everything else still uses the default.',
      },
    ],
  },
  {
    id: 'ipnet-next-hop-arp',
    title: 'Predict which address a host ARPs for',
    why: 'ARP failures look like "Destination Host Unreachable" or plain silence. Knowing which address should be ARPed for tells you which machine or link to look at.',
    teach: `
Ethernet delivers frames by MAC address, so before sending, a host needs the MAC of the **next hop**. Which address is that?

1. Do the routing decision (the previous two skills).
2. If the destination is on-link, the next hop is **the destination itself**.
3. If the packet goes through a gateway, the next hop is **the gateway**. The host ARPs for the gateway's address, not the destination's.
4. The IP header still carries the real destination. Only the Ethernet frame is addressed to the gateway's MAC.

This is why a host never ARPs for a remote address. If you see ws01 sending ARP requests for 10.0.20.10, ws01 thinks that address is local, which points straight at a wrong prefix.
`,
    example: {
      problem: 'ws01 (10.0.10.25/24, gateway 10.0.10.1) pings srv01 at 10.0.20.10 with an empty ARP cache. Which ARP request does it send, and what are the frame\'s and packet\'s destinations?',
      steps: [
        'Routing decision: 10.0.20.10 is not on 10.0.10.0/24, so the packet goes via the gateway 10.0.10.1.',
        'Next hop = the gateway, so ws01 broadcasts: **"Who has 10.0.10.1?"**',
        'rtr01 answers with its MAC on that interface, 52:54:00:a1:00:01.',
        'The frame goes to **52:54:00:a1:00:01** (rtr01). Inside it, the IP packet\'s destination is still **10.0.20.10**.',
      ],
      answer: 'ws01 ARPs for 10.0.10.1. The frame is addressed to rtr01\'s MAC; the packet stays addressed to 10.0.20.10.',
    },
    drills: [
      {
        id: 'ipnet-next-hop-arp-d1', kind: 'text', level: 'beginner', concepts: ['net.arp', 'net.routing'], learn: ['lesson/ipnet/skills'],
        prompt: 'ws01 (10.0.10.25/24, gateway 10.0.10.1) sends to ns1 at **10.0.10.53** with an empty ARP cache. Which IP address does it ARP for?',
        accept: ['10.0.10.53'], placeholder: 'a.b.c.d',
        explanation: '10.0.10.53 is on ws01\'s own network 10.0.10.0/24, so it is on-link and ws01 ARPs for the destination itself.',
      },
      {
        id: 'ipnet-next-hop-arp-d2', kind: 'text', level: 'beginner', concepts: ['net.arp', 'net.routing'], learn: ['lesson/ipnet/skills'],
        prompt: 'Same host. It now sends to **203.0.113.80** on the Internet. Which IP address does it ARP for?',
        accept: ['10.0.10.1'], placeholder: 'a.b.c.d',
        explanation: '203.0.113.80 is not on 10.0.10.0/24, so the packet goes to the default gateway. ws01 ARPs for the gateway 10.0.10.1, never for the remote address.',
      },
      {
        id: 'ipnet-next-hop-arp-d3', kind: 'multi', level: 'intermediate', concepts: ['net.arp', 'net.routing'], learn: ['lesson/ipnet/skills', 'lesson/ipnet/internals'],
        prompt: 'ws01 sends a packet to srv01 (10.0.20.10) through rtr01. Which statements are true of the frame that leaves ws01? Select all that apply.',
        options: [
          { text: 'The destination MAC is rtr01\'s MAC on the office network', correct: true },
          { text: 'The destination IP is 10.0.20.10', correct: true },
          { text: 'The destination IP is 10.0.10.1', misconception: 'The gateway only appears at the Ethernet layer. The IP header keeps the real destination end to end.' },
          { text: 'The destination MAC is srv01\'s MAC', misconception: 'srv01 is on a different network. ws01 cannot reach its MAC and never learns it.' },
        ],
        explanation: 'MAC addresses change at every hop, IP addresses do not (unless NAT rewrites them). So the frame is addressed to the gateway\'s MAC and the packet to 10.0.20.10.',
      },
      {
        id: 'ipnet-next-hop-arp-d4', kind: 'single', level: 'intermediate', concepts: ['net.arp', 'net.cidr'], learn: ['lesson/ipnet/skills', 'lesson/ipnet/troubleshoot'],
        prompt: 'A capture on ws01 shows repeated `ARP, Request who-has 10.0.20.10 tell 10.0.10.25`. What is the most likely fault on ws01?',
        options: [
          { text: 'Its prefix is too short (for example /16), so it thinks 10.0.20.10 is local', correct: true },
          { text: 'Its default gateway is wrong', misconception: 'A wrong gateway would make ws01 ARP for the wrong gateway address, not for the remote destination.' },
          { text: 'srv01 is switched off', misconception: 'Even with srv01 running, ws01 should never ARP for an address on another subnet.' },
        ],
        explanation: 'A host only ARPs for a destination it believes is on-link. Asking for 10.0.20.10 means ws01\'s prefix covers 10.0.20.x, so the mask is wrong.',
      },
    ],
  },
  {
    id: 'ipnet-read-icmp',
    title: 'Read ping and ICMP results to see how far a packet got',
    why: 'The error message, or the lack of one, tells you which hop failed. Reading it correctly saves you testing every machine on the path.',
    teach: `
When a packet can't be delivered, the device that gives up usually sends an ICMP error back. **Who** sends it and **what** it says tell you where the packet stopped.

- **Reply** (\`64 bytes from …\`): the path works in both directions. The **TTL** in the reply tells you how many routers it crossed: Linux starts at 64, so ttl=63 means one router.
- **Destination Host Unreachable** from a router: the packet reached that router, but its ARP for the final host got no answer.
- **Destination Host Unreachable** from your own address: your own host's ARP failed, so the packet never left.
- **Time to live exceeded**: the TTL ran out on the way, often a routing loop.
- **Nothing at all** (100% loss, no errors): something dropped the packet silently. A firewall drop is the usual cause, but so is a missing return route: the request arrives and the reply has nowhere to go.

The habit to build: read who answered, then decide where to look next.
`,
    example: {
      problem: 'From ws01, `ping -c 2 10.0.20.10` prints:\n```\nFrom 10.0.10.1 icmp_seq=1 Destination Host Unreachable\nFrom 10.0.10.1 icmp_seq=2 Destination Host Unreachable\n```\nWhere did the packets get to?',
      steps: [
        'The error comes **from 10.0.10.1**, which is rtr01. So the packets reached rtr01: ws01\'s routing and gateway are fine.',
        '"Destination Host Unreachable" from a router means it tried to ARP for the destination on its connected network and nobody answered.',
        'So the problem is on the far side of rtr01: srv01 is down, unplugged, or on the wrong address or VLAN.',
        'Next check: from rtr01, `ip neigh show 10.0.20.10` will show FAILED or INCOMPLETE.',
      ],
      answer: 'The packets reached rtr01, which could not find srv01 on the server network. Look at srv01 and its link, not at ws01.',
    },
    drills: [
      {
        id: 'ipnet-read-icmp-d1', kind: 'text', level: 'beginner', concepts: ['net.icmp', 'net.routing'], learn: ['lesson/ipnet/skills'],
        prompt: 'A Linux server replies to your ping with **ttl=62**. How many routers are between you and it? (The server starts at TTL 64.)',
        accept: ['2', 'two'], placeholder: 'number',
        explanation: 'Each router decreases the TTL by one. 64 − 62 = 2 routers.',
      },
      {
        id: 'ipnet-read-icmp-d2', kind: 'single', level: 'beginner', concepts: ['net.icmp'], learn: ['lesson/ipnet/skills'],
        prompt: 'A ping to a server on another network shows **100% packet loss and no error messages**. Which explanation fits?',
        options: [
          { text: 'Something drops the packets silently: a firewall, or a missing return route on the server', correct: true },
          { text: 'The local host has no route to the destination', misconception: 'With no route at all, ping fails at once with "Network is unreachable". It does not wait silently.' },
          { text: 'A router could not find the host with ARP', misconception: 'That produces "Destination Host Unreachable" from the router, not silence.' },
        ],
        explanation: 'Silence means nobody reported a problem. Either a device dropped the packet on purpose (a firewall with a drop rule), or the request arrived but the reply could not be routed back.',
      },
      {
        id: 'ipnet-read-icmp-d3', kind: 'single', level: 'intermediate', concepts: ['net.icmp', 'net.arp'], learn: ['lesson/ipnet/skills'],
        prompt: '`ping 10.0.20.10` on ws01 prints `From 10.0.10.25 icmp_seq=1 Destination Host Unreachable`. 10.0.10.25 is ws01 itself. Where is the problem?',
        options: [
          { text: 'On ws01: it could not resolve the next hop with ARP, so nothing left the host', correct: true },
          { text: 'On rtr01: it could not reach srv01', misconception: 'Then the error would come from rtr01\'s address, 10.0.10.1.' },
          { text: 'On srv01: its firewall rejected the ping', misconception: 'A reject would come from srv01 (and usually say "Port unreachable" or "administratively prohibited").' },
        ],
        explanation: 'The error comes from ws01\'s own address, so ws01 gave up before sending: its ARP for the next hop failed. Check the gateway address or, if the destination looks local, the prefix.',
      },
      {
        id: 'ipnet-read-icmp-d4', kind: 'order', level: 'intermediate', concepts: ['net.icmp', 'net.routing'], learn: ['lesson/ipnet/skills', 'lesson/ipnet/troubleshoot'],
        prompt: 'Put these checks for a "can\'t reach srv01" problem on ws01 in order, so that each check needs only what the checks before it have already proved, plus exactly one new thing that must work.',
        items: ['ip route get 10.0.20.10 on ws01', 'ping 10.0.10.1 (the gateway)', 'ping 10.0.20.10 (srv01)', 'ping srv01.corp.lab (by name)'],
        explanation: 'Work outwards: first confirm ws01\'s own routing decision, then the first hop, then the destination by address, and only then by name. Each step proves the one before it works, so the first failure points at the broken layer.',
      },
    ],
  },
];
