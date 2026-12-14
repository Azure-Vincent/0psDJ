// Primers for the networking lessons: plain-language explanations, each idea
// with a concrete example from the lab. Example output is taken from the
// simulator (ws01 = 10.0.10.25, rtr01 = the router, srv01 = 10.0.20.10,
// ns1 = 10.0.10.53, ext01 = 203.0.113.80 on the "Internet").

import type { Primer } from '../types';

export const IPNET_PRIMER: Primer = {
  oneLiner: 'Every machine on a network has an **IP address**. When it wants to reach another machine, it has two options: if the other machine is on the same network, it talks to it directly; if not, it hands the packet to a **router** (the gateway), which forwards it one step closer to the destination.',
  analogy: `
Picture a building with numbered flats and a post room. If you have a letter for someone on **your own floor**, you carry it over yourself. If the letter is for **another building**, you drop it at the post room (the **default gateway**), because the post room knows where the other buildings are and you don't.

The **street address** is the IP address (10.0.10.25). The **name on the letterbox** is the MAC address (52:54:00:d4:00:19). You need that name for the last few metres, so the letter ends up in the right box. And **ARP**? That's you asking out loud on the landing "who lives at flat 10.0.10.1?" and writing down the letterbox name you hear back.

Here's where the analogy stops working: real routers forward packets in microseconds, they keep no copy, and each packet of a conversation may be handled independently of the others.`,
  ideas: [
    {
      title: 'Every address has a network part and a host part',
      explain: 'Look at the /24 on the end of 10.0.10.25/24. That\'s the **prefix length**, and it tells you how many of the leading bits name the network. With /24, the first three numbers (10.0.10) are the network and the last one is the host. So if two machines share the same network part, they\'re on the **same subnet**, and they can talk to each other directly without a router.',
      example: 'Take ws01, which is **10.0.10.25/24**, and ns1, which is **10.0.10.53/24**. Both sit in 10.0.10.0/24, so ws01 talks to ns1 directly. Now look at srv01, which is **10.0.20.10**. Its network part is 10.0.20, which is different, so ws01 needs a router to reach it.',
    },
    {
      title: 'The routing table decides where each packet goes',
      explain: 'How does the kernel decide where to send a packet? For every packet, it looks up the destination in its **routing table** and picks the most specific route that matches (the one with the longest prefix). If nothing more specific matches, there\'s the **default route** (0.0.0.0/0): it matches everything else and points at the gateway.',
      example: 'Run `ip route` on ws01 and you\'ll see two routes. An address like 10.0.10.53 matches `10.0.10.0/24 dev eth0`, so the kernel delivers it directly. An address like 10.0.20.10 only matches `default via 10.0.10.1`, so the kernel sends it to rtr01.\n```\ndefault via 10.0.10.1 dev eth0 onlink\n10.0.10.0/24 dev eth0 proto kernel scope link src 10.0.10.25\n```',
    },
    {
      title: 'ARP turns the next hop\'s IP address into a MAC address',
      explain: 'Ethernet frames are delivered by **MAC address**, not by IP address. So before your host can send anything, it needs the MAC of the **next hop**. That\'s the destination itself when it\'s on the same subnet, and the gateway when it isn\'t. To find it, the host sends an ARP broadcast asking for it, then caches the answer so it doesn\'t have to ask again (you can see the cache with `ip neigh`).',
      example: 'When ws01 sends to srv01 (10.0.20.10), it never ARPs for 10.0.20.10, because that address isn\'t on its subnet. Instead it ARPs for the **gateway**, 10.0.10.1, and puts rtr01\'s MAC on the frame. Here\'s the cache entry that results:\n```\n10.0.10.1 dev eth0 lladdr 52:54:00:a1:00:01 REACHABLE\n```',
    },
    {
      title: 'Routers forward, and replies need a route back',
      explain: 'A router has an address in each network it connects, and it forwards packets between them. At each hop it also lowers the **TTL** by one. One more thing is easy to forget: communication needs a path **in both directions**. Getting the request there is only half of it, because the server must also be able to route its reply back to the client.',
      example: 'rtr01 has 10.0.10.1 on the office side and 10.0.20.1 on the servers side. When ws01 pings srv01, the packet arrives with TTL 63 instead of 64, which tells you one router was crossed. Now suppose srv01 had no default route. The request would still arrive, but the reply would never leave srv01.',
    },
    {
      title: 'ICMP reports what went wrong',
      explain: '`ping` uses ICMP echo request and echo reply. But ICMP does more than that: routers also use it to send **errors** back to the sender, such as "destination unreachable" or "TTL exceeded". Read the error message carefully, because it tells you how far the packet got.',
      example: 'Say you get "Destination Host Unreachable" from 10.0.10.1. That means the packet reached rtr01, but rtr01 couldn\'t find srv01 on its local network (ARP failed). Compare that with a plain timeout and no message at all: there, something dropped the packet silently, and that\'s often a firewall.',
    },
  ],
  walkthrough: {
    title: 'ws01 pings srv01 (10.0.10.25 → 10.0.20.10)',
    intro: 'Let\'s follow one packet from alice\'s workstation to the server on another subnet, and then follow the reply back.',
    steps: [
      { label: 'Is the destination on my subnet?', detail: 'ws01 starts by comparing 10.0.20.10 with its own network, 10.0.10.0/24. They\'re different networks, so the packet has to go to the gateway. You can see the decision with `ip route get 10.0.20.10`.', show: '10.0.20.10 via 10.0.10.1 dev eth0 src 10.0.10.25 uid 1000' },
      { label: 'Find the gateway\'s MAC address', detail: 'ws01 looks up 10.0.10.1 in its neighbour cache. If the entry is missing, it broadcasts an ARP request, "who has 10.0.10.1?", and rtr01 answers with 52:54:00:a1:00:01.' },
      { label: 'Send the frame to the router', detail: 'The Ethernet frame is addressed to **rtr01\'s MAC**, but the IP packet inside it still says destination **10.0.20.10**. That\'s the pattern to remember: MAC addresses change at every hop, and IP addresses don\'t (unless NAT is involved).' },
      { label: 'rtr01 forwards the packet', detail: 'rtr01 receives the packet on eth0 and looks up 10.0.20.10 in its own routing table, where it finds the connected route 10.0.20.0/24 on eth1. It lowers the TTL from 64 to 63, ARPs for srv01 and sends a new frame out of eth1.' },
      { label: 'srv01 replies', detail: 'srv01 addresses its answer to 10.0.10.25. That address isn\'t on srv01\'s subnet, so srv01 uses **its** own default route (10.0.20.1), and the reply travels the same way back.' },
      { label: 'ws01 sees the reply', detail: 'ping prints one line for each reply it receives. Notice ttl=63: that confirms there\'s one router in the path.', show: '64 bytes from 10.0.20.10: icmp_seq=1 ttl=63 time=1.350 ms' },
    ],
  },
  misconceptions: [
    { myth: 'If I can ping the gateway, the network is fine.', truth: 'That only proves your own subnet works. You still haven\'t tested the next router, the destination\'s subnet, its default route or any firewall in between. So test hop by hop: the gateway first, then the destination, then the destination by name.' },
    { myth: 'The router changes the destination IP address at each hop.', truth: 'Only the **MAC addresses** change at each hop. The source and destination IP addresses stay the same from end to end. NAT is the exception, and when it happens it\'s done deliberately.' },
    { myth: 'A wrong subnet mask only affects that one host.', truth: 'The mask changes which addresses the host thinks are local. Suppose ws01 had /16 instead of /24. It would then ARP for 10.0.20.10 directly instead of using the gateway, and nothing would answer.' },
  ],
  checks: [
    { q: 'ws01 (10.0.10.25/24) sends a packet to ns1 (10.0.10.53). Which MAC address is on the frame?', a: 'The MAC of ns1 itself. The destination is on the same subnet, so no router is involved.' },
    { q: 'ws01 sends a packet to 203.0.113.80. Which MAC address is on the frame this time?', a: 'The MAC of rtr01 (10.0.10.1). The destination isn\'t local, so the next hop is the default gateway.' },
    { q: 'A ping reply shows ttl=62. If the server started at 64, what does that tell you?', a: 'Two routers each lowered the TTL by one on the way back, so the reply crossed two hops.' },
    { q: 'srv01 has no default route, and ws01 pings it. What happens?', a: 'The request reaches srv01, but srv01 has no route back to 10.0.10.25, so it can\'t send the reply. All ws01 sees is a timeout.' },
  ],
};

export const TRANSPORT_PRIMER: Primer = {
  oneLiner: 'IP gets packets to the right machine. **TCP** and **UDP** take it from there: they use **port numbers** to get the data to the right **program** on that machine. And **DNS** turns names like srv01.corp.lab into the addresses IP needs.',
  analogy: `
Think of an IP address as the address of an office building. The **port** is then the department inside it: 22 is the SSH desk, 80 is the web desk and 53 is the DNS desk.

**TCP** works like a phone call. You dial, the other side picks up (that's the handshake), you talk in order, and you notice when the line drops. **UDP** works like a postcard. You send it and hope it arrives: there's no call set-up and no confirmation.

**DNS** is the company directory. You look up "srv01.corp.lab" and get its number, 10.0.20.10. If the directory is wrong, you'll dial the wrong number, even though the phone network itself works perfectly.`,
  ideas: [
    {
      title: 'A connection is identified by its addresses and ports',
      explain: 'A server program **listens** on a port. A client, for its side, picks a temporary (ephemeral) source port. Put the four values together (client IP:port, server IP:port) and you have the identity of one conversation. That\'s why many clients can talk to the same server port at once: each conversation has its own combination.',
      example: 'On srv01, `ss -tlnp` lists which program listens where:\n```\nLISTEN 0 128  0.0.0.0:22  0.0.0.0:*  users:(("sshd",pid=414,fd=3))\nLISTEN 0 511  0.0.0.0:80  0.0.0.0:*  users:(("nginx",pid=421,fd=6))\n```\nSo alice\'s SSH session is 10.0.10.25:53567 → 10.0.20.10:22.',
    },
    {
      title: 'TCP opens with a three-way handshake',
      explain: 'Before any data moves, TCP sets the connection up in three steps. The client sends **SYN**, the server answers **SYN-ACK**, and the client confirms with **ACK**. Only then is data exchanged. Pay attention to how the handshake fails, because that tells you a lot.',
      example: 'Run `nc -zv srv01.corp.lab 22` and it succeeds, which means the handshake completed. Port 25 is different: nothing listens there and a firewall drops the SYN, so ws01 waits and then reports "Connection timed out". If nothing listened and no firewall got in the way, srv01 would answer with a **RST** instead, and you\'d see "Connection refused".',
    },
    {
      title: '"Refused" and "timed out" mean different things',
      explain: '**Refused** means the machine answered "nobody here" (a RST). So the network path works, and the service isn\'t listening. **Timed out** means no answer came back at all. That points to a firewall drop, a routing problem or a machine that is down.',
      example: 'Stop nginx on srv01, and `curl http://srv01.corp.lab/` says "Connection refused" immediately. Have nftables drop port 80 instead, and curl hangs for a while and then says "Connection timed out".',
    },
    {
      title: 'UDP has no connection',
      explain: 'UDP sends single datagrams, with no handshake and no retransmission. If the application cares whether a datagram arrived, it does the retrying itself. Why would anything use that? DNS queries, DHCP and NTP use UDP because each exchange is one short question and one short answer.',
      example: 'A DNS query from ws01 to ns1 is one UDP packet to port 53, and one packet comes back as the reply. If it\'s lost, the resolver asks again once its timeout has passed. You set that with `options timeout:2 attempts:2` in /etc/resolv.conf.',
    },
    {
      title: 'DNS: names, records and the resolver',
      explain: 'Programs don\'t query DNS servers themselves. They ask the system **resolver**, which reads `/etc/resolv.conf` and queries the name server listed there. The server answers from its **zone**, which holds the records: A records for IPv4 addresses, AAAA for IPv6 and SRV for services. Each answer is then cached for as long as its TTL says.',
      example: 'Here\'s a resolver configuration, followed by a lookup:\n```\n$ cat /etc/resolv.conf\nsearch corp.lab\nnameserver 10.0.10.53\n$ dig +short srv01.corp.lab\n10.0.20.10\n```\nNotice the `search corp.lab` line. Because of it, typing `ssh srv01` works too: the resolver tries srv01.corp.lab.',
    },
  ],
  walkthrough: {
    title: 'alice runs "curl http://srv01.corp.lab/"',
    steps: [
      { label: 'Resolve the name', detail: 'curl starts by asking the resolver for srv01.corp.lab. ws01 sends a UDP query to ns1 (10.0.10.53:53) and gets an A record back.', show: ';; ANSWER SECTION:\nsrv01.corp.lab.\t\t3600\tIN\tA\t10.0.20.10' },
      { label: 'Pick a source port', detail: 'The kernel chooses an unused ephemeral port on ws01, for example 52088. So the connection will be 10.0.10.25:52088 → 10.0.20.10:80.' },
      { label: 'Handshake', detail: 'The SYN goes out (through rtr01, as you saw in the IP lesson). srv01 answers SYN-ACK because nginx listens on port 80, and ws01 sends the ACK. The connection is now ESTABLISHED.' },
      { label: 'Request and response', detail: 'curl sends "GET / HTTP/1.1" with "Host: srv01.corp.lab", and nginx answers with a status line and the page. Underneath, TCP numbers the bytes and retransmits anything that gets lost.', show: 'HTTP/1.1 200 OK\nServer: nginx/1.22.1\nContent-Type: text/html' },
      { label: 'Close', detail: 'Both sides send FIN and acknowledge the other\'s. The client side then stays in TIME_WAIT for a while. Why? So that late packets of this connection aren\'t confused with a new one.' },
    ],
  },
  misconceptions: [
    { myth: '"Connection refused" means the firewall blocked me.', truth: 'Usually it\'s the opposite. The packet reached the machine, and its kernel answered RST because no program listens on that port (or because a firewall rule explicitly **rejects**). A firewall that **drops** packets gives you a timeout instead.' },
    { myth: 'If ping works, the service must be reachable.', truth: 'Ping tests ICMP to the machine, not TCP to the port. The service may still be stopped, or listening only on 127.0.0.1, or blocked by a rule that happens to allow ICMP.' },
    { myth: 'I changed the DNS record, so everybody sees the new address now.', truth: 'Resolvers and clients cache answers for as long as the record\'s TTL says (3600 s here). So old answers can live on for up to an hour after you make the change.' },
  ],
  checks: [
    { q: 'ss shows nginx listening on 127.0.0.1:80 only. What do clients on other machines get?', a: '"Connection refused". The kernel has no listener on the external address, so it answers with a RST.' },
    { q: 'Which protocol and port does a normal DNS query use?', a: 'UDP port 53. TCP 53 is used for large answers and zone transfers.' },
    { q: 'ssh to srv01 hangs for 10 seconds and then says "Connection timed out". Can you name two possible causes?', a: 'A firewall dropping TCP 22 (on srv01 or on a router), a routing problem (no path there or no route back), or srv01 being down.' },
    { q: '`ssh srv01` works, but `ssh srv01.corp.lab.` was never typed. Why does the short name work?', a: 'Because of the `search corp.lab` line in /etc/resolv.conf: the resolver appends that domain to short names.' },
  ],
};

export const DHCP_PRIMER: Primer = {
  oneLiner: '**DHCP** hands out IP addresses automatically. A new machine shouts "I need an address", a DHCP server offers one from its pool together with the gateway and the DNS server, and the machine **leases** that address for a limited time.',
  analogy: `
Think of a hotel reception desk. A guest arrives and asks for a room (DISCOVER). The desk offers room 100 (OFFER). The guest says "yes, room 100 please" (REQUEST) and gets the key card, with the Wi-Fi password and the breakfast hours written on it (ACK: the address, the gateway and DNS).

The key card stops working at checkout time (that's lease expiry). A guest who wants to stay longer asks for an extension well before then (renewal at half the lease time).

Here's where the analogy stops: the "guest" has no address yet when asking, so everything has to be shouted to the whole floor (broadcast).`,
  ideas: [
    {
      title: 'Four messages: DISCOVER, OFFER, REQUEST, ACK',
      explain: 'The exchange has four steps. The client broadcasts a **DISCOVER**. Servers answer with an **OFFER**. The client then broadcasts a **REQUEST** naming the offer it accepts, which also tells the other servers to withdraw theirs, and the chosen server confirms with an **ACK**. Take the first letters and you get **DORA**, which is how to remember it.',
      example: 'ws02 already has a lease, so when you run `sudo dhclient -v eth0` on it, it skips straight to REQUEST/ACK:\n```\nDHCPREQUEST for 10.0.10.100 on eth0 to 255.255.255.255 port 67\nDHCPACK of 10.0.10.100 from 10.0.10.53\nbound to 10.0.10.100 -- renewal in 300 seconds.\n```',
    },
    {
      title: 'The lease carries more than an address',
      explain: 'The ACK doesn\'t only carry an address. It also carries options that configure the client: **router** (the default gateway), **domain-name-servers**, the domain name and the lease time. That\'s why a wrong option is so disruptive: it breaks every client at once, while the address itself looks fine.',
      example: 'Here\'s ns1\'s /etc/dhcp/dhcpd.conf for the office:\n```\noption domain-name-servers 10.0.10.53;\ndefault-lease-time 600;\n\nsubnet 10.0.10.0 netmask 255.255.255.0 {\n    range 10.0.10.100 10.0.10.150;\n    option routers 10.0.10.1;\n}\n```\nImagine a typo in `option routers`. Every laptop would still get an address, but it would have no way off its subnet.',
    },
    {
      title: 'Leases expire and are renewed',
      explain: 'A lease doesn\'t last forever, so the client renews it in stages. At **T1** (half the lease) it asks its own server directly to renew. If that fails, at **T2** (7/8 of the lease) it asks any server, by broadcast. And if the lease expires, the client must stop using the address.',
      example: 'With a 600 s lease, ws02 renews after 300 s (that\'s the "renewal in 300 seconds" you saw). Now suppose ns1 is down for an hour. ws02 keeps working until its lease runs out, and only then loses its address. That\'s the thing to remember about DHCP outages: they show up late.',
    },
    {
      title: 'Broadcasts stop at routers: relays forward them',
      explain: 'A DISCOVER is a broadcast, and routers don\'t forward broadcasts. So how does a client reach a server on another network? A **DHCP relay** on the router catches the broadcast, writes its own address on that network into the **giaddr** field, and forwards the message as unicast to the server. The server then picks the pool whose subnet contains giaddr.',
      example: 'dev01 on VLAN 30 has no DHCP server on its subnet. So rtr01 runs dhcrelay on eth3.30 (10.0.30.1) and forwards the requests to ns1. ns1 sees giaddr 10.0.30.1 and leases an address from its 10.0.30.0/24 pool.',
    },
  ],
  walkthrough: {
    title: 'ws02, a laptop, joins the office network',
    steps: [
      { label: 'DISCOVER', detail: 'ws02 has no address yet. So it sends a broadcast from 0.0.0.0:68 to 255.255.255.255:67, and puts its MAC address in the message.' },
      { label: 'OFFER', detail: 'dhcpd on ns1 picks a free address from the office pool (10.0.10.100) and offers it, together with the options.' },
      { label: 'REQUEST', detail: 'ws02 broadcasts "I take 10.0.10.100 from server 10.0.10.53". Why broadcast again? So that any other DHCP server knows its offer was declined.' },
      { label: 'ACK', detail: 'ns1 records the lease in /var/lib/dhcp/dhcpd.leases and confirms it. ws02 then configures 10.0.10.100/24, a default route via 10.0.10.1 and the nameserver 10.0.10.53.' },
      { label: 'Renew', detail: 'After half the lease time, ws02 sends a unicast REQUEST to ns1, gets a new ACK, and the timer starts again. The user sees nothing of this.' },
    ],
  },
  misconceptions: [
    { myth: 'A client with an IP address got it from DHCP correctly, so DHCP is fine.', truth: 'Not necessarily. The client may have a valid address but wrong **options** (gateway, DNS). Or it may be holding an old lease that hasn\'t expired yet, while the server is already broken.' },
    { myth: 'One DHCP server per subnet is required.', truth: 'One central server can serve many subnets through **relays** on the routers. The giaddr field tells it which subnet each request comes from.' },
    { myth: 'An address starting with 169.254 is a configuration I set somewhere.', truth: 'You didn\'t set it anywhere. That\'s the automatic link-local fallback a client uses when **no DHCP answer arrived at all**. So look at the path to the server.' },
  ],
  checks: [
    { q: 'What do the four letters of DORA stand for?', a: 'DISCOVER, OFFER, REQUEST, ACK.' },
    { q: 'Every laptop gets an address, but none can reach anything outside its subnet. Which DHCP setting do you check first?', a: '`option routers` (the default gateway) in the server\'s subnet declaration.' },
    { q: 'Why does a DHCP server on another subnet need a relay?', a: 'Clients broadcast, and routers don\'t forward broadcasts. So the relay picks up the request, forwards it to the server as unicast and fills in giaddr.' },
    { q: 'The DHCP server crashed 10 minutes ago and nobody has complained yet. Why not?', a: 'Clients keep their leases until they expire. The problems only appear when leases can\'t be renewed.' },
  ],
};

export const NAT_PRIMER: Primer = {
  oneLiner: '**NAT** lets many machines with private addresses share one public address. The router rewrites the source address of outgoing packets, and remembers what it did so that replies find their way back. It can also forward incoming connections to an inside server, which is called **port forwarding**.',
  analogy: `
Think of a company switchboard. Employees have internal extensions (private addresses). When one of them calls out, the other side sees the company's main number (the public address). The switchboard remembers which extension made the call, and puts the reply through to it.

**Port forwarding** is the receptionist's rule "calls for sales on line 80 go to extension 10.0.20.10".

Here's where the analogy stops: NAT doesn't decide *whether* a call is allowed. That's the firewall's job.`,
  ideas: [
    {
      title: 'Private addresses are not routed on the Internet',
      explain: 'The ranges 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16 can be used by anyone inside a network, and that\'s exactly why Internet routers won\'t deliver packets **to** them. So think about a packet that leaves with source 10.0.10.25: it could never get a reply.',
      example: 'In the lab, ext01 (203.0.113.80) stands for a server on the Internet, and it has no route to 10.0.0.0/8. Without NAT on rtr01, a reply from ext01 to 10.0.10.25 would have nowhere to go.',
    },
    {
      title: 'Source NAT (masquerade) rewrites outgoing connections',
      explain: 'When a connection leaves through the uplink, the router replaces the private source address with its own public address. That\'s source NAT. **Masquerade** is a form of source NAT that uses whatever address the outgoing interface happens to have.',
      example: 'Here\'s the relevant part of rtr01\'s ruleset:\n```\nchain postrouting {\n  type nat hook postrouting priority srcnat; policy accept;\n  oifname "eth2" masquerade\n}\n```\nWith that rule in place, ws01\'s request to ext01 leaves rtr01 with source 203.0.113.2.',
    },
    {
      title: 'The router remembers each translation',
      explain: 'How do replies get back to the right machine? Connection tracking (**conntrack**) keeps a table of translated flows, so replies are rewritten back automatically. One consequence: only the first packet of a connection consults the NAT rules.',
      example: 'Run `conntrack -L` on rtr01 and each entry shows both directions. Look at the second half: the reply is expected at 203.0.113.2, which is the router, not at ws01:\n```\ntcp 6 117 ... src=10.0.10.25 dst=203.0.113.80 sport=47002 dport=80 src=203.0.113.80 dst=203.0.113.2 sport=80 dport=47002\n```',
    },
    {
      title: 'Destination NAT (port forwarding) publishes an inside server',
      explain: 'This is NAT in the other direction. For incoming connections to the public address on a given port, the router rewrites the **destination** to an inside server. One detail matters for your firewall rules: DNAT happens before filtering, so the firewall sees the **inside** address.',
      example: 'Take the rule `iifname "eth2" tcp dport 80 dnat to 10.0.20.10:80`. A browser on ext01 that opens http://203.0.113.2/ actually gets srv01\'s page. And a forward rule that allows it must mention 10.0.20.10 port 80, not 203.0.113.2.',
    },
  ],
  walkthrough: {
    title: 'ws01 downloads a page from ext01 through rtr01',
    steps: [
      { label: 'ws01 sends the SYN', detail: 'The packet is 10.0.10.25:47002 → 203.0.113.80:80. ws01 has no idea that NAT exists.' },
      { label: 'rtr01 routes it to eth2', detail: 'Routing chooses the uplink, eth2, because of the default route. The forward filter allows office → Internet traffic.' },
      { label: 'Postrouting: masquerade', detail: 'The packet leaves eth2 rewritten as 203.0.113.2:47002 → 203.0.113.80:80, and conntrack stores the mapping for later.' },
      { label: 'ext01 replies to the router', detail: 'From ext01\'s point of view the client is at 203.0.113.2, so that\'s where it sends its SYN-ACK.' },
      { label: 'rtr01 reverses the translation', detail: 'conntrack recognises the reply, rewrites the destination back to 10.0.10.25:47002 and forwards it to ws01. In the end curl gets "HTTP/1.1 200 OK".' },
    ],
  },
  misconceptions: [
    { myth: 'NAT protects my network like a firewall.', truth: 'NAT hides addresses, but only as a side effect. What\'s allowed through is decided by filter rules. A router with NAT and no filter still forwards anything that is routed to it.' },
    { myth: 'A forward rule for a port forward should match the public address and port.', truth: 'DNAT runs in prerouting, which comes before the forward filter. So the filter sees the translated inside address and port, and that\'s what the rule has to match.' },
    { myth: 'Changing a NAT rule fixes existing connections.', truth: 'NAT decisions are stored per connection. Existing flows keep the old translation until they end or until you flush them (`conntrack -F`).' },
  ],
  checks: [
    { q: 'Which part of the packet does masquerade change, and in which chain does it happen?', a: 'The source address (and possibly the port), in the postrouting chain, after routing.' },
    { q: 'Outbound connections from the office time out, and a capture on eth2 shows source 10.0.10.25. What is missing?', a: 'The source NAT (masquerade) rule for traffic leaving eth2.' },
    { q: 'Port 8080 on the public address is forwarded to 10.0.20.10:80. Which port must the forward filter allow?', a: 'Port 80 to 10.0.20.10, because the filter sees the packet after DNAT.' },
    { q: 'Why can\'t ext01 open a connection to 10.0.10.25 directly?', a: 'Private addresses aren\'t routed on the Internet. ext01 has no route to 10.0.0.0/8, and nothing on rtr01 forwards the connection in.' },
  ],
};

export const VLAN_PRIMER: Primer = {
  oneLiner: 'A **VLAN** splits one physical switch into several separate networks. You assign each port to VLAN 10, 20 or 30, and machines in different VLANs can\'t talk to each other directly. Where traffic should cross from one VLAN to another, a **router** connects them.',
  analogy: `
Picture one large open-plan office with coloured carpets. People on the blue carpet (VLAN 10) only hear other blue people, and people on the green carpet (VLAN 20) only hear green. The colours share the same floor (the same switch), but conversations stay within a colour.

A **trunk** is a corridor that carries all the colours at once. Everyone who walks through it wears a colour badge (the **802.1Q tag**), so the other end knows where they belong.

The **router** is the reception desk, where a blue person can leave a message for a green person, if the rules allow it.`,
  ideas: [
    {
      title: 'Access ports belong to one VLAN',
      explain: 'A port that connects to a normal computer is an **access port**. Frames arrive on it untagged, and the switch assigns them to the port\'s VLAN (its **PVID**). From then on it only delivers them to ports in the same VLAN. The computer itself doesn\'t know that VLANs exist.',
      example: 'On sw01, `bridge vlan show` tells you which port is in which VLAN: swp1–swp4 are in VLAN 10 (office), swp5–swp6 in VLAN 20 (servers) and swp8–swp9 in VLAN 30 (dev):\n```\nswp1   10 PVID Egress Untagged\nswp5   20 PVID Egress Untagged\nswp8   30 PVID Egress Untagged\n```',
    },
    {
      title: 'Trunks carry several VLANs with tags',
      explain: 'What about a link that has to carry more than one VLAN, such as switch to router, switch to switch or switch to hypervisor? That\'s a **trunk**. To keep the VLANs apart on the shared link, each frame gets a 4-byte **802.1Q tag** holding the VLAN number.',
      example: 'On sw01, swp7 is the trunk to rtr01, and it carries VLAN 30 tagged: `swp7  1 PVID Egress Untagged / 30`. On the other end, rtr01 sees VLAN 30 as the interface **eth3.30**.',
    },
    {
      title: 'Each VLAN is its own subnet and broadcast domain',
      explain: 'Broadcasts such as ARP and DHCP DISCOVER stay inside the VLAN. That\'s why each VLAN gets its own IP subnet, and why traffic between VLANs has to be **routed**.',
      example: 'dev01 (10.0.30.25, VLAN 30) can\'t ARP for srv01 (VLAN 20), even though both cables end on sw01. Instead it sends to its gateway, 10.0.30.1 on rtr01, and rtr01 routes the packet to 10.0.20.10.',
    },
    {
      title: 'Router-on-a-stick: one cable, many gateways',
      explain: 'A router doesn\'t need one cable per VLAN. With a single trunk link it can have a **sub-interface** for each VLAN (eth3.30 with VLAN ID 30, for example), and each sub-interface holds the gateway address of its VLAN. The one thing to watch: the VLAN ID on the router must match the one on the switch.',
      example: 'Suppose rtr01\'s sub-interface were created as eth3.31 by mistake. dev01\'s frames (tagged 30) would still arrive on rtr01, but they\'d match no interface. The result: the gateway would be unreachable for the whole VLAN.',
    },
  ],
  walkthrough: {
    title: 'dev01 (VLAN 30) opens a web page on srv01 (VLAN 20)',
    steps: [
      { label: 'dev01 sends to its gateway', detail: '10.0.20.10 isn\'t in 10.0.30.0/24, so dev01 sends an untagged frame to the MAC of 10.0.30.1. It goes out of dev01\'s only interface.' },
      { label: 'sw01 classifies the frame', detail: 'The frame enters sw01 on access port swp8. That port has PVID 30, so the frame belongs to VLAN 30.' },
      { label: 'Out on the trunk, tagged', detail: 'sw01 learned the gateway\'s MAC on swp7 in VLAN 30. So it sends the frame out of that port, this time with an 802.1Q tag saying "VLAN 30".' },
      { label: 'rtr01 routes between VLANs', detail: 'Because of the tag, the frame is delivered to eth3.30. rtr01 routes it to eth1 (10.0.20.0/24), and the packet reaches srv01 through access port swp5 in VLAN 20.' },
      { label: 'The reply takes the same path in reverse', detail: 'The steps run backwards: srv01 → 10.0.20.1 → rtr01 → eth3.30 (tagged 30) → sw01 swp7 → swp8 untagged → dev01.' },
    ],
  },
  misconceptions: [
    { myth: 'Machines on the same switch can always talk to each other.', truth: 'Only if they\'re in the same VLAN. Different VLANs are separate networks, even when they\'re on the same switch.' },
    { myth: 'VLANs are a security boundary on their own.', truth: 'What VLANs separate is broadcast domains. Anything the router between them allows can still cross, so it\'s the firewall rules on the router that decide.' },
    { myth: 'The computer needs to be configured for its VLAN.', truth: 'On an access port the switch takes care of it, and the computer sends ordinary untagged frames. Only trunk endpoints (routers, hypervisors) configure tags.' },
  ],
  checks: [
    { q: 'A new server is plugged into swp9, but it should be on the server network. What do you change?', a: 'The access VLAN (PVID) of swp9 on sw01, from 30 to 20.' },
    { q: 'What does an 802.1Q tag contain that matters most here?', a: 'The VLAN ID, which is 12 bits long.' },
    { q: 'After a trunk change, all of VLAN 30 can\'t reach its gateway. What do you check on sw01?', a: 'That VLAN 30 is still allowed on the trunk port swp7 (`bridge vlan show dev swp7`).' },
    { q: 'Why does each VLAN need its own IP subnet?', a: 'Hosts decide "local or via the gateway" by subnet. A VLAN is a separate broadcast domain, so cross-VLAN traffic has to go through the router.' },
  ],
};

export const IPV6_PRIMER: Primer = {
  oneLiner: '**IPv6** is the newer version of IP. Its addresses are 128 bits long, so there are plenty for every device. Hosts usually configure themselves from **router advertisements** (SLAAC), they find their neighbours with **Neighbor Discovery** instead of ARP, and IPv6 runs side by side with IPv4 (that\'s called dual stack).',
  analogy: `
IPv4 is a city where the street numbers ran out, so whole buildings have to share one number (NAT). IPv6 is a city with a number for every room. It's generous enough that each street (a subnet, /64) has more numbers than will ever be used.

New residents don't ask a desk for a number. Instead, the street sign (the router advertisement) says "this street is 2001:db8:30::/64", and each resident builds their own number from the street name plus something unique of their own.`,
  ideas: [
    {
      title: 'Reading an IPv6 address',
      explain: 'An IPv6 address is eight groups of four hex digits. To keep it readable, you can drop the leading zeros in a group, and you can write one run of all-zero groups as `::`. Subnets are almost always **/64**, which means the first half is the network and the second half is the host (the **interface identifier**).',
      example: 'Take dev01\'s address, `2001:db8:30:0:5054:ff:fee7:1e/64`. The network is 2001:db8:30::/64 (VLAN 30). The interface identifier is 5054:ff:fee7:1e, and it\'s derived from dev01\'s MAC, 52:54:00:e7:00:1e.',
    },
    {
      title: 'Every interface has a link-local address',
      explain: 'Every IPv6 interface has an address that starts with **fe80::**, and that address only works on that one link. You\'ll see these addresses often, because routers use them as the next hop, and Neighbor Discovery runs over them.',
      example: 'Look at dev01\'s default route. It points at a link-local address, not a global one:\n```\ndefault via fe80::5054:ff:fea1:4 dev eth0 proto ra metric 1024\n```',
    },
    {
      title: 'SLAAC: hosts configure themselves from router advertisements',
      explain: 'Routers periodically send **Router Advertisements** (RA) that carry the prefix and some flags. A host takes the prefix, adds its own interface identifier to build an address, and installs a default route to the router. The **M** and **O** flags tell the host whether to use DHCPv6 for addresses or for other settings.',
      example: 'rtr01 runs radvd on eth3.30 and announces 2001:db8:30::/64. On dev01, the routes show `proto ra`. That tells you they came from the advertisement, not from a config file.',
    },
    {
      title: 'Neighbor Discovery replaces ARP, and needs ICMPv6',
      explain: 'IPv6 has no ARP broadcasts. Instead it uses ICMPv6 **Neighbor Solicitation/Advertisement** messages, sent to multicast addresses. That has a consequence for firewalls: one that blocks all ICMPv6 breaks IPv6 completely.',
      example: 'srv01\'s ruleset has `meta l4proto ipv6-icmp accept`. Remove that line and srv01 stops answering neighbour solicitations. Nothing reaches it over IPv6 any more, while IPv4 keeps working.',
    },
  ],
  walkthrough: {
    title: 'dev01 gets IPv6 connectivity without any configuration',
    steps: [
      { label: 'Link-local address', detail: 'When eth0 comes up, dev01 forms fe80::5054:ff:fee7:1e from its MAC. It then checks that nobody else is using that address (duplicate address detection).' },
      { label: 'Router solicitation', detail: 'dev01 asks "any routers here?" by sending an ICMPv6 Router Solicitation to the all-routers multicast group.' },
      { label: 'Router advertisement', detail: 'radvd on rtr01 answers with the prefix 2001:db8:30::/64, its own link-local address and the lifetimes.' },
      { label: 'Global address and default route', detail: 'dev01 combines the prefix with its interface identifier to get a global address, and installs a default route via the router\'s link-local address.', show: 'inet6 2001:db8:30:0:5054:ff:fee7:1e/64 scope global dynamic mngtmpaddr\n   valid_lft 86400sec preferred_lft 14400sec' },
      { label: 'Talk to srv01 over IPv6', detail: 'curl -6 http://srv01.corp.lab/ uses srv01\'s AAAA record (2001:db8:20::10). Before it can send anything, dev01 resolves the router\'s link-layer address with Neighbor Discovery.' },
    ],
  },
  misconceptions: [
    { myth: 'IPv6 needs NAT like IPv4.', truth: 'There are enough addresses for every device, so nobody has to share one. Firewalls control access, and NAT is generally not used with IPv6.' },
    { myth: 'Blocking ICMPv6 is safe hardening.', truth: 'Neighbor Discovery and router advertisements are both ICMPv6. If you block it, you break address resolution and path MTU discovery.' },
    { myth: 'If IPv4 works, the IPv6 path does too.', truth: 'They\'re separate stacks, with separate routes, forwarding settings and firewall rules. And dual-stack clients may prefer IPv6, so they can fail where IPv4 would have worked.' },
  ],
  checks: [
    { q: 'How would you shorten 2001:0db8:0030:0000:0000:0000:0000:0010?', a: '2001:db8:30::10' },
    { q: 'Which address family and prefix does fe80::1 belong to?', a: 'IPv6 link-local, fe80::/10 (used as fe80::/64). It\'s valid only on the attached link.' },
    { q: 'dev01 has only a fe80:: address. What is probably missing?', a: 'Router advertisements. Either radvd isn\'t running on the router, or the RAs are being blocked.' },
    { q: 'What replaces ARP in IPv6?', a: 'Neighbor Discovery, which uses ICMPv6 Neighbor Solicitation and Advertisement messages.' },
  ],
};

export const NETIF_PRIMER: Primer = {
  oneLiner: 'A **network interface** is how the kernel sends and receives frames. Some are physical NICs (eth0) and some are virtual (bridges, VLAN sub-interfaces, dummies). Each one has a name, a MAC address, a state and an MTU, and your configuration has to refer to the right name.',
  analogy: `
Think of interfaces as the doors of a building. Some open onto a street (a physical NIC with a cable). Some open onto an internal corridor (a bridge joining several doors). And some are signs on a door saying "only visitors with a blue badge" (a VLAN sub-interface).

The configuration file is a list of instructions for each door, by name. So if you rename a door ("eth0" becomes "ens3"), the instructions point at a door that no longer exists.`,
  ideas: [
    {
      title: 'Names, MAC addresses and state',
      explain: 'Each interface has a **name** (eth0, ens3, br0) and a **MAC address**. It also has two states. The administrative state (UP/DOWN) says whether it\'s enabled. The carrier state says whether a link is detected, and LOWER_UP is how that shows up.',
      example: 'Here\'s `ip -d link show eth0` on srv01:\n```\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP\n    link/ether 52:54:00:c3:00:0a brd ff:ff:ff:ff:ff:ff\n```\nYou can see both UP and LOWER_UP, so the interface is enabled and the cable is connected.',
    },
    {
      title: 'Virtual interfaces are built on top of others',
      explain: 'Not every interface is a piece of hardware. A **bridge** joins interfaces into one switch. A **VLAN sub-interface** (eth3.30) sends and receives frames with one VLAN tag on its parent. A **dummy** interface is an always-up place to put an address.',
      example: 'sw01 is a Linux bridge, br0, with ports swp1–swp9. rtr01\'s eth3.30 is VLAN 30 on eth3. And if you want to see every interface the kernel knows about, virtual or not, `ls /sys/class/net` lists them.',
    },
    {
      title: 'Configuration refers to interfaces by name',
      explain: 'On Debian, /etc/network/interfaces has one stanza per interface, and each stanza names its interface. What if the name in the file doesn\'t exist? Then ifup fails, and the machine boots without that address.',
      example: 'Here\'s the stanza for srv01:\n```\nauto eth0\niface eth0 inet static\n    address 10.0.20.10/24\n    gateway 10.0.20.1\n```\nIf a new virtual NIC shows up as ens4, this stanza configures nothing, and srv01 is unreachable after the reboot.',
    },
    {
      title: 'A bridge port must actually be in the bridge',
      explain: 'A switch port can exist without being attached to the bridge. In that case it forwards nothing, even though its link is up.',
      example: 'Say swp5 is up, but `bridge link` doesn\'t list it. srv01 then has a link light and an address, and still can\'t reach its gateway.',
    },
  ],
  walkthrough: {
    title: 'Checking a server\'s network interface from the bottom up',
    steps: [
      { label: 'Does the kernel see the device?', detail: 'Run `ls /sys/class/net` or `ip -br link`. If the device is missing, you have a driver problem or a virtual hardware problem.', show: 'eth0  lo' },
      { label: 'Is it up, with a link?', detail: 'Run `ip link show eth0` and look for UP and LOWER_UP. If you see UP without LOWER_UP, read it as "no cable/no switch port".' },
      { label: 'Does it have the right address?', detail: 'Run `ip -br addr`. The address should match the plan. If there\'s no address at all, the configuration often names another interface.' },
      { label: 'Is the switch side right?', detail: 'Now look at the switch. Is the port in the bridge, and is it in the right VLAN (`bridge vlan show`)?' },
      { label: 'Does the gateway answer?', detail: '`ping` the gateway, then look at `ip neigh`. If you find a REACHABLE entry, layer 2 works.' },
    ],
  },
  misconceptions: [
    { myth: 'The interface is UP, so the network works.', truth: 'UP is only the administrative state. Without LOWER_UP there\'s no link. And even with a link, the VLAN, the address and the bridge membership still matter.' },
    { myth: 'Interface names never change.', truth: 'They can. New virtual hardware, driver changes or predictable naming can turn eth0 into ens3, and the configuration has to follow.' },
    { myth: 'A bridge is something only switches have.', truth: 'Every Linux hypervisor and container host uses bridges too. That\'s how they connect virtual machines and containers to the network.' },
  ],
  checks: [
    { q: 'What does LOWER_UP mean in `ip link` output?', a: 'The carrier is detected, which means there\'s a working link at the physical layer.' },
    { q: 'After a VM migration, srv01 boots with no address and ifup complains about eth0. What\'s the first thing to check?', a: 'The interface name. Look at `ip -br link` / `ls /sys/class/net`, then update /etc/network/interfaces to match.' },
    { q: 'What is eth3.30?', a: 'A VLAN sub-interface on eth3 that sends and receives frames tagged VLAN 30.' },
    { q: 'Which command lists a Linux bridge\'s ports and their VLANs?', a: '`bridge link` and `bridge vlan show`.' },
  ],
};

export const MTU_PRIMER: Primer = {
  oneLiner: 'The **MTU** is the largest packet a link can carry (1500 bytes on Ethernet). A bigger packet has to be split or refused. The trouble starts when a link in the middle of the path is smaller and the "too big" messages are blocked: large transfers hang, while small requests still work.',
  analogy: `
Think of lorries on a road with a low bridge. Most roads allow lorries 4 m high (1500 bytes). One tunnel allows only 3.5 m (a VPN or PPPoE link with MTU 1400).

What happens when a tall lorry reaches the tunnel? Either it gets split into two smaller ones (fragmentation), or, if it says "do not split me" (the DF flag), it's turned back with a note saying "max 3.5 m" (ICMP *fragmentation needed*). The sender then loads smaller lorries.

Now suppose someone tears up the notes (a firewall dropping ICMP). Lorries keep arriving and keep being turned away. That's the **black hole**.`,
  ideas: [
    {
      title: 'Packet size vs. MTU',
      explain: 'What exactly does the MTU count? The whole IP packet: the IP header (20 bytes) + the transport header + the data. So a ping with 1472 bytes of data makes a 1500-byte packet (1472 + 8 ICMP + 20 IP).',
      example: 'Try it from ws01. 1472 bytes of data fit, and one byte more doesn\'t:\n```\n$ ping -c 1 -M do -s 1472 10.0.20.10\n1480 bytes from 10.0.20.10: icmp_seq=1 ttl=63\n$ ping -c 1 -M do -s 1473 10.0.20.10\nping: local error: message too long, mtu=1500\n```',
    },
    {
      title: 'Don\'t Fragment and path MTU discovery',
      explain: 'Modern TCP sets the **DF** (don\'t fragment) flag on its packets. So when a router can\'t forward a packet that big, it drops it and sends back ICMP "fragmentation needed, next-hop MTU 1400". The sender remembers the smaller **path MTU** and resends in packets that fit.',
      example: '`tracepath -n 203.0.113.80` reports the path MTU it found: `Resume: pmtu 1500 hops 2 back 2`. If the path had a 1400 link in it, tracepath would print pmtu 1400 instead.',
    },
    {
      title: 'TCP MSS: agreeing on segment size up front',
      explain: 'There\'s a way to avoid the problem before it starts. In the handshake, each side announces its **MSS** (the largest amount of data per segment), which is the MTU minus 40 for IPv4. Routers can clamp the MSS so that it fits a smaller link, and then the problem never happens.',
      example: 'On an interface with MTU 1500, the MSS is 1460. A router in front of a 1400-byte tunnel rewrites it to 1360 (`tcp option maxseg size set rt mtu`).',
    },
    {
      title: 'The black hole symptom',
      explain: 'When "fragmentation needed" is filtered, small packets pass and large ones vanish. Here\'s what that typically looks like: the handshake, the login and short commands all work, but a download, a big page or an `ls` of a large directory hangs.',
      example: 'curl from ws01 connects and gets the headers, but then stalls at "0 out of 4718592 bytes received". Meanwhile `curl -I` (headers only) works fine.',
    },
  ],
  walkthrough: {
    title: 'A download crosses a link with a smaller MTU',
    steps: [
      { label: 'Handshake', detail: 'Both ends announce MSS 1460, because their own interfaces are 1500. These are small packets, so everything works.' },
      { label: 'First full-size segment', detail: 'Now the server sends a full 1500-byte packet, with DF set.' },
      { label: 'The narrow link', detail: 'The router before the 1400-byte link can\'t forward the packet, and because of DF it isn\'t allowed to fragment it either. So it drops the packet and sends ICMP type 3 code 4, "fragmentation needed, MTU 1400", to the server.' },
      { label: 'If the ICMP arrives', detail: 'The server lowers its path MTU for this destination and resends in 1400-byte packets. The download continues after a tiny delay.' },
      { label: 'If a firewall drops that ICMP', detail: 'The server never learns why its packets vanish. It retransmits at the same size, backs off, and the transfer hangs. That\'s a PMTUD black hole. There are two fixes: allow the ICMP, or clamp the MSS on the router.' },
    ],
  },
  misconceptions: [
    { myth: 'Blocking all ICMP is a harmless security measure.', truth: 'ICMP "fragmentation needed" is how path MTU discovery works. If you block it, you create black holes for large transfers.' },
    { myth: 'If ping works, MTU cannot be the problem.', truth: 'Default pings are only 84 bytes. To test the MTU, use `ping -M do -s 1472`, which sends full-size packets that may not be fragmented.' },
    { myth: 'Setting a larger MTU always makes things faster.', truth: 'Every device on the path has to support the larger MTU. A mismatch on one link drops large frames silently.' },
  ],
  checks: [
    { q: 'How many bytes of ping data fill a 1500-byte IPv4 packet?', a: '1472 (1500 − 20 IP header − 8 ICMP header).' },
    { q: 'SSH logs in fine, but `cat bigfile` hangs. What do you suspect?', a: 'An MTU problem on the path, with ICMP "fragmentation needed" filtered. In other words, a PMTUD black hole.' },
    { q: 'What is the TCP MSS on a normal Ethernet link?', a: '1460 bytes (1500 − 20 IP − 20 TCP).' },
    { q: 'Can you name two fixes for a black hole?', a: 'Allow ICMP fragmentation-needed / packet-too-big through the firewall, or clamp the TCP MSS on the router. A third option is to make the MTUs match.' },
  ],
};

export const TLS_PRIMER: Primer = {
  oneLiner: '**TLS** does two things: it encrypts a connection, and it proves the server is who it claims to be. The proof is a **certificate**, which is a public key with a name attached, signed by a **certificate authority** that the client already trusts.',
  analogy: `
A certificate is like a passport. It shows a name (www.corp.lab, srv01.corp.lab), a photo (the public key), an expiry date and a stamp from an issuing authority. You trust the passport because you trust the authority that issued it, not because the holder says so.

A **chain** is the statement "this passport was issued by a regional office, and the regional office is accredited by the ministry". Your browser carries the list of ministries it trusts (the **root CAs**). So what if the regional office's accreditation letter (the intermediate certificate) is missing? Then the passport can't be checked.`,
  ideas: [
    {
      title: 'What a certificate says',
      explain: 'A certificate answers a few questions. Who is it for? That\'s the subject. Which host names is it valid for? Those are the **Subject Alternative Names**. Who signed it? That\'s the issuer. It also holds the validity dates, the public key and the issuer\'s signature.',
      example: 'Here\'s what srv01\'s certificate says: subject CN=www.corp.lab, SANs www.corp.lab and srv01.corp.lab, issuer "Corp Lab Issuing CA 1", valid Jun 2026 – Jul 2027.',
    },
    {
      title: 'The chain of trust',
      explain: 'A server sends its own certificate **plus the intermediates**. The client follows that chain upwards until it reaches a **root** that it has in its trust store. If an intermediate is missing, the root is unknown or a signature is broken, verification fails.',
      example: 'Run `openssl s_client -connect srv01.corp.lab:443` and it shows the chain the server sends:\n```\ndepth=2 C = US, O = Corp Lab, CN = Corp Lab Root CA\ndepth=1 C = US, O = Corp Lab, CN = Corp Lab Issuing CA 1\ndepth=0 CN = www.corp.lab\nVerification: OK\n```',
    },
    {
      title: 'The name must match',
      explain: 'The client checks that the name it connected to appears in the certificate\'s SANs. If it doesn\'t, the certificate is rejected, even when it\'s perfectly valid for another name.',
      example: '`curl https://srv01.corp.lab/` works, because srv01.corp.lab is in the SANs. `curl -I https://10.0.20.10/` fails with "curl: (60) SSL: no alternative certificate subject name matches target host name \'10.0.20.10\'". Why? The address isn\'t in the certificate.',
    },
    {
      title: 'Certificate and private key belong together',
      explain: 'How does the server prove the certificate is its own? It uses the matching **private key** in the handshake. That\'s why nginx refuses to start with a key that doesn\'t match its certificate.',
      example: 'Suppose that after a renewal you copy the new certificate but keep the old key. `nginx -t` then fails with "key values mismatch", and the site goes down at the next reload.',
    },
  ],
  walkthrough: {
    title: 'curl opens https://srv01.corp.lab/',
    steps: [
      { label: 'TCP connection', detail: 'It starts with a normal handshake to 10.0.20.10:443.' },
      { label: 'ClientHello', detail: 'curl offers the TLS versions and ciphers it supports, and names the site it wants (SNI: srv01.corp.lab).' },
      { label: 'Server sends its certificate chain', detail: 'nginx answers with its certificate for www.corp.lab / srv01.corp.lab and the intermediate, "Corp Lab Issuing CA 1". It also proves that it holds the private key.' },
      { label: 'curl verifies', detail: 'curl asks three questions. Are the dates valid? Is the name srv01.corp.lab in the SANs? Does the chain end at a root in /etc/ssl/certs (Corp Lab Root CA, installed with update-ca-certificates)? Here the answer to all three is yes.' },
      { label: 'Encrypted request', detail: 'The two sides agree on keys (X25519), the HTTP request travels encrypted, and curl prints the response.', show: 'New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nVerify return code: 0 (ok)' },
    ],
  },
  misconceptions: [
    { myth: '`curl -k` fixes certificate errors.', truth: '`-k` doesn\'t fix anything: it turns verification off. That\'s fine for a quick test, but it hides exactly the problem (expiry, name, chain) that you need to fix.' },
    { myth: 'If it works in my browser, the server configuration is right.', truth: 'Browsers cache intermediates and may fetch missing ones. Command-line clients and other servers don\'t do that. So test with openssl s_client.' },
    { myth: 'Encryption means the server is trustworthy.', truth: 'TLS proves that the server holds a key certified for that name, and it encrypts the traffic. It tells you nothing about what the site does.' },
  ],
  checks: [
    { q: 'Where does a client check which names a certificate is valid for?', a: 'In the Subject Alternative Name (SAN) extension.' },
    { q: 'openssl s_client says "unable to get local issuer certificate". What are two possible causes?', a: 'Either the server doesn\'t send the intermediate certificate along with its own, or the client doesn\'t trust the root CA.' },
    { q: 'Why does nginx refuse to start after a certificate renewal?', a: 'Often because the new certificate doesn\'t match the private key configured next to it.' },
    { q: 'What does `-k` do in curl?', a: 'It skips certificate verification, which is insecure.' },
  ],
};
