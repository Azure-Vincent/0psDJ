import type { Skill } from '../types';

// Core skills of the DHCP lesson. Lab: ns1 10.0.10.53 runs isc-dhcp-server (office pool
// 10.0.10.100–150, router 10.0.10.1, 600 s leases); ws02 is a DHCP client; rtr01 relays VLAN 30
// (eth3.30, 10.0.30.1) to ns1 with dhcrelay; dev02 gets 10.0.30.100–150.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'dhcp-read-dora',
    title: 'Read a DHCP exchange and say which message is missing',
    why: 'dhclient -v and the server log both print the DORA messages. Seeing which one never came tells you whether to look at the client, the path or the server.',
    teach: `
A client with no address gets one in four messages, **DORA**:
1. **DISCOVER**, client to everyone: from 0.0.0.0 port 68 to 255.255.255.255 port 67. The client has no address and knows no server, so it can only broadcast.
2. **OFFER**, server to client: the address it proposes, in the **yiaddr** ("your IP address") field, plus options such as the router and DNS servers.
3. **REQUEST**, client to everyone: "I take this address from that server". It's broadcast so that other servers that made offers know they were turned down.
4. **ACK**, server to client: the lease is recorded, and only now does the client configure the address. If the server can't give that address after all, it sends **NAK** and the client starts again with DISCOVER.

On the client, \`sudo dhclient -v eth0\` prints one line per message. Read it from the top and find where the pattern breaks:
- **DISCOVER lines repeating, then "No DHCPOFFERS received."**: no server answered. The request never reached a server, or the server chose not to answer (it logs why: "no free leases", "unknown network segment").
- **REQUEST then NAK**: a server refused the address the client asked for, usually because the client remembered an address from another network.
- **Only REQUEST and ACK**: nothing is wrong. A client that remembers its lease skips DISCOVER and asks for the same address again (INIT-REBOOT).

On the server, \`journalctl -u isc-dhcp-server\` shows the same exchange from the other side, with lines like \`DHCPDISCOVER from 52:54:00:d4:00:42 via eth0\` and \`DHCPOFFER on 10.0.10.100 to 52:54:00:d4:00:42 via eth0\`. If the server log has no DISCOVER from the client's MAC, the request never arrived; if it has the DISCOVER and an explanation instead of an OFFER, the server is the place to fix.
`,
    example: {
      problem: 'ws02 has no address. On ws02:\n```\n$ sudo dhclient -v eth0\nDHCPDISCOVER on eth0 to 255.255.255.255 port 67 interval 3\nDHCPDISCOVER on eth0 to 255.255.255.255 port 67 interval 7\nDHCPDISCOVER on eth0 to 255.255.255.255 port 67 interval 12\nNo DHCPOFFERS received.\n```\nOn ns1, `journalctl -u isc-dhcp-server` shows `DHCPDISCOVER from 52:54:00:d4:00:42 via eth0: network 10.0.10.0/24: no free leases`. What failed?',
      steps: [
        'The client sent only DISCOVERs and got no OFFER, so the exchange stopped at step 2.',
        'The server log has the DISCOVER from ws02\'s MAC, so the broadcast reached ns1: the path and the interface are fine.',
        'Instead of an OFFER, dhcpd logged "no free leases": every address in 10.0.10.100–150 is taken.',
        'An exhausted pool isn\'t reported to the client at all. dhcpd stays silent, which is why the client only sees its own DISCOVERs.',
      ],
      answer: 'The server received the DISCOVER but had no free address to offer. Enlarge the range or shorten the leases; ws02 itself is fine.',
    },
    drills: [
      {
        id: 'dhcp-read-dora-d1', kind: 'text', level: 'beginner', concepts: ['net.dhcp'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/internals'],
        prompt: 'In a DHCP OFFER, which field carries the address the server proposes to the client?',
        accept: ['yiaddr'], placeholder: 'field',
        explanation: 'yiaddr ("your IP address") holds the offered address. chaddr holds the client\'s MAC and giaddr the relay\'s address.',
      },
      {
        id: 'dhcp-read-dora-d2', kind: 'multi', level: 'beginner', concepts: ['net.dhcp'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/internals'],
        prompt: 'A client with no previous lease gets an address from a server on its own network. Which of these messages does the **client** send as a broadcast? Select all that apply.',
        options: [
          { text: 'DISCOVER', correct: true },
          { text: 'REQUEST (the one that accepts the offer)', correct: true },
          { text: 'OFFER', misconception: 'The server sends the OFFER, not the client. ISC dhcpd addresses it to the client\'s MAC.' },
          { text: 'The REQUEST it sends at T1 to renew', misconception: 'At T1 the client has an address and knows its server, so it sends the renewal by unicast straight to that server.' },
        ],
        explanation: 'DISCOVER is broadcast because the client knows no server. The accepting REQUEST is broadcast so that every server that offered hears the choice.',
      },
      {
        id: 'dhcp-read-dora-d3', kind: 'single', level: 'intermediate', concepts: ['net.dhcp'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/internals'],
        prompt: 'What does this dhclient output show?',
        exhibit: 'DHCPREQUEST for 10.0.10.130 on eth0 to 255.255.255.255 port 67\nDHCPNAK from 10.0.30.1\nDHCPDISCOVER on eth0 to 255.255.255.255 port 67 interval 3\nDHCPOFFER of 10.0.30.104 from 10.0.30.1\nDHCPREQUEST for 10.0.30.104 on eth0 to 255.255.255.255 port 67\nDHCPACK of 10.0.30.104 from 10.0.30.1',
        options: [
          { text: 'The laptop remembered an office address, the server refused it for this network, and the laptop got a new address with a full DORA', correct: true },
          { text: 'The DHCP server is misconfigured, because it sent a NAK', misconception: 'A NAK for an address that belongs to another network is correct behaviour for an authoritative server. The client then recovered normally.' },
          { text: 'Two DHCP servers are fighting over the client', misconception: 'Every answer comes from the same address (10.0.30.1, the relay). Nothing points at a second server.' },
        ],
        explanation: 'The first REQUEST without a DISCOVER is INIT-REBOOT: the client asked for its remembered address 10.0.10.130. It does not belong to VLAN 30, so the server answered NAK, and the client started over.',
      },
      {
        id: 'dhcp-read-dora-d4', kind: 'single', level: 'intermediate', concepts: ['net.dhcp'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/troubleshoot'],
        prompt: 'A client shows only repeated DISCOVERs. On the server, `journalctl -u isc-dhcp-server` has **no line at all** with the client\'s MAC. Which cause fits?',
        options: [
          { text: 'The DISCOVER never reaches the server: the client is on another network with no relay, or dhcpd does not listen on that interface', correct: true },
          { text: 'The pool is exhausted', misconception: 'Then the server would log the DISCOVER followed by "no free leases".' },
          { text: 'The server hands out a wrong option routers', misconception: 'Options only matter once the client has a lease. This client never got an OFFER.' },
        ],
        explanation: 'If the server logged nothing for that MAC, it never saw the request. Check that the client is on a segment the server serves (directly or through a relay) and INTERFACESv4.',
      },
    ],
  },
  {
    id: 'dhcp-lease-timers',
    title: 'Work out the lease timers and say which state a client is in',
    why: 'DHCP failures often appear hours after the cause, and the timers explain when. You also need them to read a client log that shows renewals failing.',
    teach: `
Every lease has a length (option 51). Two timers in the same ACK tell the client when to start asking for more time:

1. **T1 = 50 %** of the lease (option 58). The client enters **RENEWING** and sends a REQUEST by **unicast** straight to the server that gave the lease, with its current address in *ciaddr*. An ACK restarts the whole lease from that moment.
2. **T2 = 87.5 %** of the lease (option 59). The client's own server has not answered, so it enters **REBINDING** and **broadcasts** its REQUEST, so that any server for this network can extend the lease.
3. **100 %**: the lease **expires**. The address and the default route are removed, and the client starts again with DISCOVER.

To work them out, multiply: T1 = lease × 0.5, T2 = lease × 0.875. With the lab's 600-second leases that's 300 s and 525 s. A handy check for T2: it's the lease minus one eighth.

When does a client lose its address after the server dies? Count from its **last ACK**, not from the outage: each client's lease runs out one full lease time after its last successful renewal. Since clients renewed at different moments, they fail one by one, up to a whole lease time after the server stopped.

How to recognise the states in a client's log (\`journalctl -t dhclient\`):
- REQUESTs "to 10.0.10.53" with no ACK: renewing (T1 passed).
- REQUESTs "to 255.255.255.255" after those: rebinding (T2 passed).
- DISCOVERs: the lease expired and the client is starting over.

\`ip -4 addr\` shows the time left on the current lease as \`valid_lft\`.
`,
    example: {
      problem: 'An office uses leases of **7200 seconds**. When does a client renew, when does it rebind, and what happens if the server is down from the moment the client got its ACK?',
      steps: [
        'T1 = 7200 × 0.5 = **3600 s** (1 hour): the client sends a unicast REQUEST to its server.',
        'The server is down, so no ACK. The client keeps trying its own server until T2.',
        'T2 = 7200 × 0.875 = **6300 s** (1 h 45 min): the client broadcasts its REQUEST so any server can answer.',
        'Still nothing. At **7200 s** (2 hours) the lease expires: the address and default route are removed and the client sends DISCOVERs.',
      ],
      answer: 'Renew at 3600 s, rebind at 6300 s, lose the address at 7200 s after the last ACK.',
    },
    drills: [
      {
        id: 'dhcp-lease-timers-d1', kind: 'text', level: 'beginner', concepts: ['net.dhcp'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/internals'],
        prompt: 'A lease is **86400 seconds** (24 hours). After how many seconds does the client first try to renew (T1)?',
        accept: ['43200', '43200s', '43200 s'], placeholder: 'seconds',
        explanation: 'T1 is 50 % of the lease: 86400 × 0.5 = 43200 s (12 hours).',
      },
      {
        id: 'dhcp-lease-timers-d2', kind: 'text', level: 'beginner', concepts: ['net.dhcp'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/internals'],
        prompt: 'A guest network hands out leases of **1200 seconds**. After how many seconds does a client start rebinding (T2) if its server does not answer?',
        accept: ['1050', '1050s', '1050 s'], placeholder: 'seconds',
        explanation: 'T2 is 87.5 % of the lease: 1200 × 0.875 = 1050 s. (Check: 1200 minus one eighth, 150, is 1050.)',
      },
      {
        id: 'dhcp-lease-timers-d3', kind: 'single', level: 'intermediate', concepts: ['net.dhcp'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/troubleshoot'],
        prompt: 'ws02 still has 10.0.10.117. Its log shows several unanswered `DHCPREQUEST for 10.0.10.117 on eth0 to 10.0.10.53 port 67`, and now `DHCPREQUEST for 10.0.10.117 on eth0 to 255.255.255.255 port 67`. Which state is it in?',
        options: [
          { text: 'REBINDING: T2 has passed, so it asks any server by broadcast', correct: true },
          { text: 'RENEWING', misconception: 'Renewing is the T1 phase, where the REQUEST goes by unicast to 10.0.10.53. The broadcast REQUEST comes after that.' },
          { text: 'INIT-REBOOT', misconception: 'INIT-REBOOT happens when a client starts up with a remembered lease. This client has been running with the address and its unicast renewals went unanswered.' },
          { text: 'INIT: the lease has expired', misconception: 'After expiry the client drops the address and sends DISCOVERs, not REQUESTs for its old address.' },
        ],
        explanation: 'Unicast REQUESTs to its server mark T1 (renewing); broadcast REQUESTs after them mark T2 (rebinding). The next stage, if nobody answers, is expiry and DISCOVER.',
      },
      {
        id: 'dhcp-lease-timers-d4', kind: 'text', level: 'advanced', concepts: ['net.dhcp'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/internals'],
        prompt: 'Leases are 600 seconds. ws02 got its last ACK from ns1 at **08:58**. ns1 crashes at 09:00 and nothing else answers DHCP. At what time does ws02 lose its address? (hh:mm)',
        accept: ['09:08', '9:08', '09:08:00', '0908'], placeholder: 'hh:mm',
        explanation: 'The lease runs a full 600 s (10 min) from the last ACK: 08:58 + 10 min = 09:08. Before that it tries to renew at 09:03 (T1) and rebinds from 09:06:45 (T2), both unanswered.',
      },
    ],
  },
  {
    id: 'dhcp-relay',
    title: 'Set up a relayed VLAN and predict where each relayed message goes',
    why: 'Most networks run one DHCP server for many VLANs. When one VLAN gets no addresses, you have to check the relay, the server\'s subnet declarations and the path between them.',
    teach: `
Routers don't forward broadcasts, so a DISCOVER on VLAN 30 never reaches ns1 on its own. A **relay agent** on the router (dhcrelay on Linux, \`ip helper-address\` on Cisco) bridges the gap:

1. The relay receives the client's broadcast on its **downstream** interface (rtr01 eth3.30).
2. It writes its own address on that network into **giaddr** (10.0.30.1) and sends the message as a **unicast** UDP packet, port 67 to port 67, to each server in its list. On the wire the packet's source is the router's address on the server side (10.0.10.1).
3. The server picks the subnet declaration that **contains giaddr**, takes an address from that pool, and sends its reply back **to giaddr**, port 67.
4. The relay passes the reply onto the client VLAN.

So a relayed VLAN needs:
- on the **server**: a \`subnet\` declaration for the VLAN's network with a range and \`option routers\` set to the relay's address on that VLAN. Without it, dhcpd logs "unknown network segment" and stays silent. The server needs no interface in the VLAN, so INTERFACESv4 doesn't change.
- on the **relay**: \`SERVERS\` with the server's address, and in \`OPTIONS\` the client-facing interfaces with \`-id\` and the server-facing one with \`-iu\`. With \`-iu\` the replies are read with a packet socket before the firewall; without it they go to a fallback UDP socket that the router's input chain filters.
- a **routed path** between the VLAN and the server, because renewals at T1 go by unicast straight from the client to the server and don't use the relay.

To locate a fault, capture on both sides of the relay: requests on the client side but nothing on the server side means the relay isn't forwarding; replies arriving on the server side but nothing on the client side means the relay isn't receiving them.
`,
    example: {
      problem: 'A guest VLAN 40 is added. rtr01 gets the sub-interface eth3.40 with 10.0.40.1/24, and the guests should get 10.0.40.100–150 from ns1. What must you configure?',
      steps: [
        'On ns1, add `subnet 10.0.40.0 netmask 255.255.255.0 { range 10.0.40.100 10.0.40.150; option routers 10.0.40.1; }`. dhcpd will match giaddr 10.0.40.1 to it. Check with `dhcpd -t`, then restart.',
        'On rtr01, add `-id eth3.40` to OPTIONS in /etc/default/isc-dhcp-relay, keeping `-id eth3.30` and `-iu eth0`, so the relay listens on the new VLAN.',
        'Restart isc-dhcp-relay and check its journal for "Listening on LPF/eth3.40/…".',
        'Make sure 10.0.40.0/24 and ns1 can reach each other by routing (and the firewall allows it), because renewals will go straight to 10.0.10.53.',
      ],
      answer: 'A subnet declaration for 10.0.40.0/24 on ns1 (router 10.0.40.1), -id eth3.40 on the relay, and a routed path for renewals.',
    },
    drills: [
      {
        id: 'dhcp-relay-d1', kind: 'text', level: 'beginner', concepts: ['net.dhcp'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/internals'],
        prompt: 'Which UDP **destination port** does a relayed DISCOVER use on its way from rtr01 to ns1?',
        accept: ['67'], placeholder: 'port',
        explanation: 'The relay sends from port 67 to the server\'s port 67, as in `IP 10.0.10.1.67 > 10.0.10.53.67`. The server\'s reply goes back to the relay\'s port 67 as well.',
      },
      {
        id: 'dhcp-relay-d2', kind: 'text', level: 'beginner', concepts: ['net.dhcp', 'net.routing'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/deploy'],
        prompt: 'In ns1\'s `subnet 10.0.30.0 netmask 255.255.255.0 { … }` block for the relayed VLAN 30, which address belongs in `option routers`?',
        accept: ['10.0.30.1'], placeholder: 'a.b.c.d',
        explanation: 'Clients in VLAN 30 need a gateway on their own network: rtr01\'s address on eth3.30, 10.0.30.1. ns1\'s own gateway (10.0.10.1) would be off-subnet for them.',
      },
      {
        id: 'dhcp-relay-d3', kind: 'multi', level: 'intermediate', concepts: ['net.dhcp'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/deploy'],
        prompt: 'To serve the new VLAN 40 (rtr01 eth3.40, 10.0.40.1) from ns1 through the existing relay, which changes are needed? Select all that apply.',
        options: [
          { text: 'A subnet declaration for 10.0.40.0/24 with a range in ns1\'s dhcpd.conf', correct: true },
          { text: '`-id eth3.40` added to the relay\'s OPTIONS', correct: true },
          { text: 'option routers 10.0.40.1 in the new subnet declaration', correct: true },
          { text: 'eth3.40 added to INTERFACESv4 on ns1', misconception: 'ns1 has no interface called eth3.40. Relayed requests arrive on ns1\'s own interface, and giaddr selects the subnet.' },
          { text: 'A second DHCP server inside VLAN 40', misconception: 'That is the alternative to a relay, not something the relay needs.' },
        ],
        explanation: 'The server needs a subnet that contains giaddr, with the right gateway; the relay needs to listen on the new client interface. INTERFACESv4 lists ns1\'s own interfaces only.',
      },
      {
        id: 'dhcp-relay-d4', kind: 'single', level: 'intermediate', concepts: ['net.dhcp'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/troubleshoot'],
        prompt: 'dev02 gets no address. On rtr01, `tcpdump -n -i eth3.30 port 67 or port 68` shows dev02\'s DISCOVERs arriving, but `tcpdump -n -i eth0 port 67` shows nothing going to ns1. Where is the fault?',
        options: [
          { text: 'The relay on rtr01 is stopped or does not listen on eth3.30', correct: true },
          { text: 'ns1 has no subnet declaration for 10.0.30.0/24', misconception: 'The request never leaves rtr01, so ns1 cannot be the cause yet. A missing subnet would show the request reaching ns1 and an "unknown network segment" log.' },
          { text: 'The relay is missing `-iu eth0`', misconception: '-iu affects how the replies come back. Here the requests are not even forwarded.' },
          { text: 'dev02\'s firewall blocks the DISCOVER', misconception: 'The DISCOVERs are seen arriving on rtr01, so they left dev02.' },
        ],
        explanation: 'Requests arrive on the client side but nothing leaves on the server side, so the relay is not forwarding. Check `systemctl status isc-dhcp-relay` and the -id interfaces in /etc/default/isc-dhcp-relay.',
      },
      {
        id: 'dhcp-relay-d5', kind: 'text', level: 'advanced', concepts: ['net.dhcp', 'fw.stateful'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/config'],
        prompt: 'Write the OPTIONS line for /etc/default/isc-dhcp-relay on rtr01 so that dhcrelay serves clients on **eth3.30** and receives the server\'s replies on **eth0** with a packet socket.',
        accept: ['OPTIONS="-id eth3.30 -iu eth0"', /^options=["']?\s*(-id\s+eth3\.30\s+-iu\s+eth0|-iu\s+eth0\s+-id\s+eth3\.30)\s*["']?$/],
        placeholder: 'OPTIONS="..."',
        explanation: '`-id` marks a downstream (client) interface and `-iu` the upstream interface towards the server. With -iu eth0 the replies are read before rtr01\'s input chain can drop them.',
      },
    ],
  },
  {
    id: 'dhcp-address-choice',
    title: 'Predict which address and options dhcpd gives a client',
    why: 'Reservations, old leases, pool size and option scope decide what each device gets. You need to predict that before you change dhcpd.conf, and to explain it when a device gets something unexpected.',
    teach: `
For each request, ISC dhcpd picks the address in this order:
1. A **host** declaration whose \`hardware ethernet\` matches the client's MAC and has a \`fixed-address\`: a **reservation**.
2. The address this MAC had before, if the **lease file** (\`/var/lib/dhcp/dhcpd.leases\`) still holds it. That's why clients tend to keep their address.
3. A free address from the \`range\` of the subnet the request came from (the receiving interface's network, or the one containing giaddr for relayed requests).
4. Nothing free: the server logs "no free leases" and **does not answer**.

Counting a range: both ends are included, so \`range 10.0.10.100 10.0.10.150\` holds 150 − 100 + 1 = **51** addresses. Keep reservations **outside** the range, so the address can never be handed to someone else as a dynamic lease.

**Options** can be written at three levels: global (top of the file), in a \`subnet\` block, or in a \`host\` block. The most specific one wins: a host's option overrides its subnet's, and a subnet's overrides the global one. A subnet without its own value inherits the global one.

The **lease file** is append-only: dhcpd writes a new entry for an address every time its state changes, and for each address the **last** entry is the current one. Read it from the bottom when you ask "who has 10.0.10.105?".

dhcpd reads dhcpd.conf only at start-up, so check a change with \`dhcpd -t\` and then restart the service.
`,
    example: {
      problem: 'ns1\'s dhcpd.conf contains the lines below. What does printer01 (MAC 52:54:00:e5:00:21) get, and what does a new laptop on VLAN 30 get as DNS server?\n```\noption domain-name-servers 10.0.10.53;\n\nsubnet 10.0.10.0 netmask 255.255.255.0 {\n    range 10.0.10.100 10.0.10.150;\n    option routers 10.0.10.1;\n}\nsubnet 10.0.30.0 netmask 255.255.255.0 {\n    range 10.0.30.100 10.0.30.150;\n    option routers 10.0.30.1;\n    option domain-name-servers 10.0.30.53;\n}\nhost printer01 {\n    hardware ethernet 52:54:00:e5:00:21;\n    fixed-address 10.0.10.21;\n}\n```',
      steps: [
        'printer01\'s MAC matches a host declaration with a fixed-address, and reservations come first: it gets **10.0.10.21**.',
        'Its router comes from the office subnet block (10.0.10.1) and its DNS server from the global line (10.0.10.53), because neither the host nor that subnet overrides it.',
        'The laptop on VLAN 30 has no reservation and no old lease, so it gets a free address from 10.0.30.100–150.',
        'Its subnet block sets its own domain-name-servers, which is more specific than the global line: it gets **10.0.30.53**.',
      ],
      answer: 'printer01 gets 10.0.10.21 with DNS 10.0.10.53; the VLAN 30 laptop gets a pool address with DNS 10.0.30.53.',
    },
    drills: [
      {
        id: 'dhcp-address-choice-d1', kind: 'text', level: 'beginner', concepts: ['net.dhcp'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/config'],
        prompt: 'How many addresses can `range 10.0.10.100 10.0.10.150;` hand out?',
        accept: ['51', 'fifty-one'], placeholder: 'number',
        explanation: 'Both ends are included: 150 − 100 + 1 = 51. Forgetting the +1 is the usual slip.',
      },
      {
        id: 'dhcp-address-choice-d2', kind: 'text', level: 'intermediate', concepts: ['net.dhcp', 'dns.resolution'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/config'],
        prompt: 'dhcpd.conf has a global `option domain-name-servers 10.0.10.53;` and, inside `subnet 10.0.30.0 …`, `option domain-name-servers 10.0.30.53;`. Which DNS server does a client in 10.0.30.0/24 get?',
        accept: ['10.0.30.53'], placeholder: 'a.b.c.d',
        explanation: 'The most specific scope wins. The subnet block\'s value overrides the global one for clients in that subnet.',
      },
      {
        id: 'dhcp-address-choice-d3', kind: 'single', level: 'intermediate', concepts: ['net.dhcp'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/troubleshoot'],
        prompt: 'These are the only entries for 10.0.10.105 in dhcpd.leases, in file order. What is the current state of the address?',
        exhibit: 'lease 10.0.10.105 {\n  binding state active;\n  hardware ethernet 52:54:00:d4:00:42;\n}\nlease 10.0.10.105 {\n  binding state free;\n  hardware ethernet 52:54:00:d4:00:42;\n}',
        options: [
          { text: 'Free: the last entry for an address is the current one', correct: true },
          { text: 'Active, leased to 52:54:00:d4:00:42', misconception: 'The file is append-only. The later "free" entry replaces the earlier "active" one, for example after the client released it.' },
          { text: 'Conflicting: dhcpd will refuse to start', misconception: 'Several entries per address are normal in an append-only file; dhcpd uses the last one.' },
        ],
        explanation: 'dhcpd appends a new entry at every change, so read the file from the bottom: the last entry for an address wins.',
      },
      {
        id: 'dhcp-address-choice-d4', kind: 'multi', level: 'intermediate', concepts: ['net.dhcp'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/troubleshoot'],
        prompt: 'The server logs "no free leases" for the office network every morning. Which changes address the cause? Select all that apply.',
        options: [
          { text: 'Enlarge the range', correct: true },
          { text: 'Shorten the lease time, so addresses of departed devices are freed sooner', correct: true },
          { text: 'Add `authoritative;`', misconception: 'authoritative lets the server NAK addresses that are wrong for the network. It does not create free addresses.' },
          { text: 'Restart the clients', misconception: 'Restarted clients ask for addresses again. The pool is still full, so they get no offer.' },
        ],
        explanation: 'The pool is too small for the devices that hold leases. More addresses, or shorter leases that return unused ones sooner, are the two levers.',
      },
      {
        id: 'dhcp-address-choice-d5', kind: 'single', level: 'advanced', concepts: ['net.dhcp'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/deploy'],
        prompt: 'A colleague reserves `fixed-address 10.0.10.120` for printer02, while the subnet still has `range 10.0.10.100 10.0.10.150`. What is the risk?',
        options: [
          { text: '10.0.10.120 lies inside the dynamic pool, so it can be handed to another client as a lease', correct: true },
          { text: 'dhcpd ignores reservations inside a range', misconception: 'The reservation still applies to printer02. The problem is that the same address is also part of the pool.' },
          { text: 'None: a reservation is always preferred over the range', misconception: 'Preference decides what printer02 gets, not whether another client can be given .120 from the pool.' },
        ],
        explanation: 'Keep reservations outside the range, for example 10.0.10.21 for printer01, so no dynamic lease can ever use the same address.',
      },
    ],
  },
  {
    id: 'dhcp-diagnose',
    title: 'Diagnose a DHCP problem from what the client got',
    why: 'Users report "no network", not "DHCP". What the client ended up with (nothing, a 169.254 address, or an address with bad options) tells you which half of DHCP to investigate.',
    teach: `
Start at the client and sort the symptom into one of four groups. Each points somewhere different.

1. **No address, or 169.254.x.x**: no lease at all. The DORA exchange failed: no server answered. Check the server and the path to it (a relay for other VLANs).
2. **An address, but nothing beyond the local subnet**: DHCP worked, but **option routers** is wrong or missing. \`ip route\` on the client shows the bad gateway.
3. **An address and routing, but no names**: DHCP worked, but **option domain-name-servers** is wrong. dhclient-script wrote it into /etc/resolv.conf.
4. **It worked, then stopped later**: a **renewal** problem. The server (or the routed path to it) stopped answering, and each client fails when its own lease runs out.

The tools, in order:
1. \`ip -4 addr\`, \`ip route\`, \`cat /etc/resolv.conf\`, and the saved lease in \`/var/lib/dhcp/dhclient.eth0.leases\`: what did the client get?
2. \`sudo dhclient -r eth0\` then \`sudo dhclient -v eth0\`: release and ask again, watching each message.
3. \`systemctl status isc-dhcp-server\` on the server: a "Listening on LPF/eth0/…" line proves interface and subnet match.
4. \`journalctl -u isc-dhcp-server\`: did the DISCOVER arrive, and what did the server do with it?
5. \`tcpdump -n -i eth0 port 67 or port 68\`: what is actually on the wire.

Why fix options on the server and not on the client? dhclient-script rewrites the route and resolv.conf from every ACK, so a hand edit on the client is overwritten at the next renewal. Fix dhcpd.conf, restart dhcpd, and the clients pick up the new value when they next renew (or at once with \`dhclient -r\` and \`dhclient -v\`).
`,
    example: {
      problem: 'ws02 can ping ns1 (10.0.10.53) but not srv01 (10.0.20.10). On ws02:\n```\n$ ip route\ndefault via 10.0.10.10 dev eth0\n10.0.10.0/24 dev eth0 proto kernel scope link src 10.0.10.104\n```',
      steps: [
        'ws02 has an address in the right network (10.0.10.104/24), so DORA worked. This is not group 1.',
        'Local traffic (ns1) works but traffic to another subnet fails: group 2, the gateway.',
        'The default route points at **10.0.10.10**, but rtr01 is 10.0.10.1. ws02 ARPs for 10.0.10.10 and nobody answers.',
        'The value came from the server, so fix `option routers 10.0.10.1;` in ns1\'s subnet block, run `dhcpd -t`, restart isc-dhcp-server, and renew on ws02.',
      ],
      answer: 'option routers on ns1 has a typo (10.0.10.10). Fix it on the server; every DHCP client picks it up when it renews.',
    },
    drills: [
      {
        id: 'dhcp-diagnose-d1', kind: 'text', level: 'beginner', concepts: ['net.dhcp'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/troubleshoot'],
        prompt: 'Type the command that asks for a lease on **eth0** and prints each DHCP message as it is sent and received.',
        accept: ['dhclient -v eth0', /^(sudo\s+)?dhclient\s+(-v\s+eth0|eth0\s+-v)$/], placeholder: 'command',
        explanation: '`dhclient -v eth0` (as root) shows DISCOVER, OFFER, REQUEST and ACK lines, or the DISCOVERs repeating when nobody answers. Run `dhclient -r eth0` first to release the current lease.',
      },
      {
        id: 'dhcp-diagnose-d2', kind: 'single', level: 'beginner', concepts: ['net.dhcp', 'net.routing'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/troubleshoot'],
        prompt: 'A new laptop shows `Autoconfiguration IPv4 Address . . : 169.254.71.12` in `ipconfig /all`. What does that tell you?',
        options: [
          { text: 'No DHCP server answered its requests, so it gave itself a link-local address', correct: true },
          { text: 'The DHCP server handed out a wrong range', misconception: 'A DHCP server never hands out 169.254 addresses in a normal setup. The client chose it because nothing answered.' },
          { text: 'DHCP worked but option routers is missing', misconception: 'Then the laptop would have a pool address with no default gateway, not a 169.254 address.' },
        ],
        explanation: '169.254.x.x (APIPA on Windows) is the fallback when no OFFER arrived. Treat it like "No DHCPOFFERS received": look at the server and the path to it.',
      },
      {
        id: 'dhcp-diagnose-d3', kind: 'single', level: 'intermediate', concepts: ['net.dhcp', 'dns.resolution'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/internals'],
        prompt: 'Every DHCP client has `nameserver 10.0.10.35` in /etc/resolv.conf, a typo for 10.0.10.53. What is the right fix?',
        options: [
          { text: 'Correct option domain-name-servers in dhcpd.conf and restart dhcpd; clients get the right value at their next renewal', correct: true },
          { text: 'Edit /etc/resolv.conf on each client', misconception: 'dhclient-script rewrites resolv.conf from every ACK, so the next renewal puts the typo back.' },
          { text: 'Restart networking on the clients only', misconception: 'The clients would ask again and receive the same wrong value from the server.' },
        ],
        explanation: 'The value comes from the server, so fix it there. Clients take it on renewal at T1, or straight away after `dhclient -r` and `dhclient -v`.',
      },
      {
        id: 'dhcp-diagnose-d4', kind: 'order', level: 'intermediate', concepts: ['net.dhcp'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/troubleshoot'],
        prompt: 'A client on the office network has no address. Put these checks in order: work from the client towards the server, and on the server confirm the service runs before you read its log, and capture packets only when the log has not explained the fault.',
        items: [
          'ip -4 addr and ip route on the client',
          'sudo dhclient -v eth0 on the client',
          'systemctl status isc-dhcp-server on the server',
          'journalctl -u isc-dhcp-server: did the DISCOVER arrive?',
          'tcpdump -n -i eth0 port 67 or port 68 on the server',
        ],
        explanation: 'First see what the client has, then watch it ask, then confirm the server runs and listens, then whether the request reached it, and finally look at the wire for anything the logs did not explain.',
      },
      {
        id: 'dhcp-diagnose-d5', kind: 'single', level: 'advanced', concepts: ['net.dhcp'], learn: ['lesson/dhcp/skills', 'lesson/dhcp/troubleshoot'],
        prompt: 'After an edit to ns1\'s dhcpd.conf, isc-dhcp-server will not start. ns1 is 10.0.10.53/24 on eth0, and INTERFACESv4="eth0". The journal says `No subnet declaration for eth0 (10.0.10.53).` What is wrong?',
        options: [
          { text: 'No subnet block in dhcpd.conf contains 10.0.10.53, for example the office block was changed to another network', correct: true },
          { text: 'INTERFACESv4 names an interface that does not exist', misconception: 'eth0 exists and dhcpd found its address (10.0.10.53). The missing piece is a matching subnet declaration.' },
          { text: 'The range is full', misconception: '"no free leases" is logged while the server runs and answers requests. This server does not start at all.' },
        ],
        explanation: 'dhcpd refuses to start when an interface it listens on has no matching subnet declaration. Compare `ip addr` on the server with the subnet lines, and check with `dhcpd -t` before restarting.',
      },
    ],
  },
];
