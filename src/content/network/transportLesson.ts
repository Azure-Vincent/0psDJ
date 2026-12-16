import type { Lesson } from '../types';

export const TRANSPORT_LESSON: Lesson = {
  id: 'transport',
  moduleId: 'A',
  title: 'TCP, UDP and DNS',
  level: 'beginner',
  summary: 'What ports and sockets are, how a TCP connection lives and dies (handshake, sequence numbers, retransmission, teardown), how UDP differs, and how a name becomes an address.',
  concepts: ['tcp.handshake', 'svc.listening', 'dns.resolution', 'dns.zone', 'net.icmp'],

  what: `
The **transport layer** (that's **TCP** and **UDP**) sits on top of [IP](#/lesson/ipnet/what), and **DNS** is the Domain Name System. We cover them together because almost every "cannot connect" problem comes down to one of two things: a name that doesn't resolve, or a connection that doesn't get through.

### Ports and sockets
You need four terms before anything else here makes sense:
- **Port**: a number from 0 to 65535. Some numbers are used by convention: 22 for SSH, 53 for DNS, 80 and 443 for the web (HTTP and HTTPS), 3389 for Remote Desktop.
- **Socket**: the protocol, an IP address and a port, taken together. For example, sshd listens on TCP 0.0.0.0:22, where 0.0.0.0 means "every address this computer has".
- **Ephemeral port**: the temporary source port a client uses for one connection (on Linux it comes from the range 32768 to 60999).
- **5-tuple**: protocol, source IP, source port, destination IP and destination port. Together these five values identify one connection, and each connection gets its own source port.

:::practice
Q: \`ss -tln\` shows a line with \`0.0.0.0:443\`. What does that mean, and from where can clients reach it?
A: A program **listens** on TCP port 443 on **every** address the machine has, so clients can reach it through any of those addresses (as long as the firewall permits it).
Q: Two browsers on the same laptop connect to the same web server on port 443 at the same time. What keeps their data apart?
A: Their **source ports**. Each connection gets its own ephemeral port, so the two 5-tuples (protocol, addresses and ports) are different.
:::

### TCP and UDP
The two transport protocols make opposite trade-offs. Here they are side by side:

| | TCP | UDP |
|---|---|---|
| Starting a conversation | a 3-way handshake first; an explicit close at the end | none: just send |
| Reliability | numbers every byte, confirms receipt, resends what was lost | none: the application must cope with loss |
| Order and flow control | delivers bytes in order; the receiver's window limits the pace | no ordering, no flow control |
| Typical uses | SSH, HTTP, SMB, LDAP, RDP | DNS queries, NTP, DHCP, syslog, voice |
| If nothing listens on the port | the server answers with a reset (RST): "Connection refused" | ICMP port unreachable (or no answer at all) |

:::practice
Q: Which transport protocol do NTP, DHCP and syslog over port 514 normally use, and what does the application have to do about lost packets?
A: They use **UDP**. The application has to handle loss itself, for example by asking again after a timeout (or by accepting that a log line may be lost).
Q: A UDP service gets no answer from a server where nothing listens on the port, and no ICMP comes back either. What does the client see?
A: Only a **timeout**, because UDP has no RST. Without the ICMP port unreachable message, the client can't tell a closed port from a dropped packet.
:::

### DNS in a nutshell
How does a program turn a name into an address? It calls the library function \`getaddrinfo()\`, which is known as the **stub resolver**. The stub resolver works like this:
1. It checks \`/etc/hosts\`.
2. If the name isn't there, it asks the DNS servers listed in \`/etc/resolv.conf\`. That usually happens over UDP port 53 (TCP is used for large answers).
3. If the name is short, it adds the **search domains** from that file, so "srv01" becomes "srv01.corp.lab".

> Simulated: TCP handshake, resets, SYN retransmission with growing waits, sequence and acknowledgement numbers, FIN close; UDP; ICMP port unreachable; a glibc-style resolver and a BIND-style DNS server. Not simulated: TCP congestion control and window behaviour.

:::practice
Q: Which file does the stub resolver check before it asks any DNS server?
A: **/etc/hosts** (that order is set by the "hosts:" line in /etc/nsswitch.conf).
Q: resolv.conf has \`search corp.lab\`. Which name is tried first when you type \`ping files01\`?
A: **files01.corp.lab**, because a short name gets the search domain added to it.
:::
`,

  internals: `
### How a TCP connection starts: the 3-way handshake
Before any data flows, the client and the server have to agree to talk. That takes three packets, and each packet carries **flags** that say what kind of packet it is.

1. **SYN** ("synchronise"): the client picks a random starting number for its bytes, called the **Initial Sequence Number (ISN)**. It sends that number along with some options (the largest segment it can receive (MSS), selective acknowledgements (SACK), window scaling, timestamps). The client's socket is now in the state SYN_SENT.
2. **SYN-ACK**: if a program is listening on that address and port, the server's kernel answers with its own ISN and acknowledges the client's (ack = client ISN + 1). The server socket is in SYN_RECV. Notice that the server **program** isn't involved yet: the kernel does this part on its own.
3. **ACK**: the client acknowledges the server's number (ack = server ISN + 1). Both sides are now ESTABLISHED. The new connection then waits in the listening socket's **accept queue** until the program picks it up with accept().

Two things can go wrong at this stage, and they look different from the client:
- **Nothing is listening** on that port. The server's kernel answers the SYN with a reset (**RST, ACK**), and the client fails at once with **ECONNREFUSED: "Connection refused"**.
- **Nothing answers at all** (a firewall drops the packet, or there's no route back). Linux resends the SYN after 1, 2, 4, 8, 16 and 32 seconds (\`net.ipv4.tcp_syn_retries = 6\`) and gives up after about 127 seconds with **ETIMEDOUT: "Connection timed out"**.

  Where does 127 come from? The wait doubles after every attempt, starting at 1 second. So there are 1 + 2 + 4 + 8 + 16 + 32 seconds between the seven SYNs, plus a last 64-second wait for an answer to the final one: 1 + 2 + 4 + 8 + 16 + 32 + 64 = 127. If \`tcp_syn_retries\` has a different value, add up the doubling waits in the same way (one wait per retry, plus the final one). In practice most programs give up sooner, because they have their own timeout (\`ssh -o ConnectTimeout\`, \`curl -m\`, \`nc -w\`).

So "refused" means a computer answered and said no, while "timed out" means nobody answered at all. That difference tells you where to look.

:::practice
Q: An admin lowered \`net.ipv4.tcp_syn_retries\` to 3 on a client. Roughly how long does an unanswered connect() now take to give up?
A: The waits double from 1 second. That's 1 + 2 + 4 between the four SYNs, plus a final wait of 8 seconds for an answer to the last one: 1 + 2 + 4 + 8 = **15 seconds**.
Q: \`nc -zv 10.0.20.40 5432\` prints "Connection refused" immediately. What does that prove about the network path to 10.0.20.40?
A: The SYN **reached a live machine**, and its kernel answered with RST. So routing works and there's no silent firewall in the way. Nothing listens on port 5432 (or a firewall rule rejects it with a TCP reset).
:::

### Sequence numbers and acknowledgements
TCP numbers every byte it sends. Say a segment carries *n* bytes starting at sequence number *s*. The other side confirms it with an acknowledgement *s + n*, which means "I have received everything before this byte". The SYN and FIN flags each count as one byte.

What if an acknowledgement doesn't arrive in time? Then the sender assumes the data was lost and sends it again.

The receiver also advertises a **window**, which is how much unacknowledged data it's willing to accept at once. This is called **flow control**, and it stops a fast sender from overwhelming a slow receiver.

One practical note: tcpdump and Wireshark normally show **relative** sequence numbers (counting from 0), because the real ones are large random numbers that are hard to read.

:::practice
Q: A server sends a segment with sequence number 5000 that carries 1460 bytes. Which acknowledgement number confirms it?
A: 5000 + 1460 = **6460**, which says "I have everything before byte 6460".
Q: A client's SYN has relative sequence number 0. Which acknowledgement number is in the server's SYN-ACK, and why isn't it 0?
A: **1**. The SYN flag counts as one byte, so the server acknowledges 0 + 1.
:::

### How a TCP connection ends
Each side closes its own direction by sending **FIN** ("finished"). The usual pattern is FIN, then ACK (often combined with the other side's FIN), then ACK. After that, the side that closed first waits in **TIME_WAIT** for twice the maximum segment lifetime (2 × MSL). The reason for the wait is that late packets from the old connection could otherwise be confused with a new connection that uses the same ports.

**RST** (reset) is the other way to end a connection. It ends it immediately, without the polite exchange. You'll see it when nothing listens, when a program crashes, or when a firewall rejects a connection "with tcp reset".

:::practice
Q: Which side of a connection ends up in TIME_WAIT, and why does that state exist?
A: The side that **closed first** (the one that sent the first FIN). It waits 2 × MSL so that late packets of the old connection can't be mistaken for a new connection on the same ports.
Q: A program crashes in the middle of a download. Which TCP flag does the client most likely see, FIN or RST?
A: **RST**. A crash ends the connection abruptly, and the polite FIN exchange only happens when a program closes the connection normally.
:::

### UDP
UDP sends a datagram and forgets about it. Its header is only 8 bytes (source port, destination port, length, checksum). There's no handshake and no resending.

So what happens when reliability matters? The application has to handle it. A DNS resolver, for example, asks again after a timeout (you set that with \`options timeout:N attempts:N\` in resolv.conf).

One more behaviour is worth knowing. A datagram sent to a port where nothing listens normally triggers an **ICMP port unreachable** message. That lets the resolver move on to the next server straight away instead of waiting.

:::practice
Q: A UDP datagram is sent to a port where nothing listens. What normally comes back, and why is that useful for a DNS resolver?
A: An **ICMP port unreachable** message comes back. The resolver learns at once that this server isn't answering DNS, so it can try the next nameserver instead of waiting for its timeout.
Q: UDP has no resending. So how does a lost DNS query still get answered?
A: The **application** handles it: the resolver waits \`timeout\` seconds and asks again, up to \`attempts\` times, as set in resolv.conf.
:::

### Name resolution step by step (glibc on Linux)
Let's follow what the resolver does when a program asks for a name:
1. **Where to look.** \`/etc/nsswitch.conf\` has a line \`hosts: files dns\`, which tells the resolver to check **/etc/hosts** first. If the name is found there, that answer wins and DNS is never asked.
2. **Which names to try.** If the name has fewer dots than the \`ndots\` option (default 1), the resolver first tries it with each **search** domain added (so \`srv01\` becomes \`srv01.corp.lab.\`). Otherwise it tries the name exactly as you typed it first.
3. **Ask the servers.** For each candidate name, it asks each **nameserver** in resolv.conf in order, up to \`attempts\` times, and waits \`timeout\` seconds for each answer.
4. **Interpret the answer**, which is what we look at next.

Here's what the resolver does with each kind of answer:
- **NOERROR with an answer**: it's done, and the address is returned.
- **NXDOMAIN** ("this name does not exist"): it tries the next candidate name.
- **SERVFAIL** ("I should know, but something is broken"): it notes the failure and still tries the next candidate name. If none of the later names answers, the program gets EAI_AGAIN, shown as "Temporary failure in name resolution".
- **A timeout or an unreachable server**: it stops at once, because it has no answer at all. The program gets EAI_AGAIN, "Temporary failure in name resolution".
- **Every candidate answered NXDOMAIN**: the program gets "Name or service not known".

:::practice
Q: resolv.conf contains \`search lab.local\` and the default ndots. A user runs \`ping web\`. Which names are tried, and in which order (assume web is not in /etc/hosts)?
A: First /etc/hosts. Then, because "web" has fewer dots than ndots (1), **web.lab.local.** is tried first, followed by **web.** on its own if the first answer is NXDOMAIN.
Q: The only nameserver in resolv.conf times out. Does the resolver go on to try the next search domain? What does the program report?
A: **No.** A timeout stops the search, because the resolver got no answer and can't tell whether the name exists. The program reports "Temporary failure in name resolution". NXDOMAIN and SERVFAIL are both answers, so after either of those the resolver does move on to the next candidate name.
:::

### The DNS server side
A DNS server is **authoritative** for the zones it holds. That means it's the official source for those names, and it marks its answers with the *aa* flag. In the lab, ns1 is authoritative for \`corp.lab\`, which it loads from a zone file.

What's in a zone file? It contains an **SOA** record (the zone's serial number and timers), **NS** records (which servers serve the zone) and the actual data, such as **A** records (name to IPv4 address) and **CNAME** records (an alias for another name).

Three server behaviours follow from this:
- If the zone file has an error and doesn't load, the server answers **SERVFAIL** ("I should know, but something is broken").
- A server that isn't authoritative for the name, and doesn't look it up elsewhere for you, answers **REFUSED**.
- A **CNAME** answer is followed to the final A record: \`www.corp.lab → srv01.corp.lab → 10.0.20.10\`.

:::practice
Q: A colleague added a record with a typo that makes the zone file invalid, then reloaded the server. What do clients now get for every name in that zone?
A: **SERVFAIL**. The server is authoritative for the zone but couldn't load it, so it can't answer anything in it.
Q: \`dig shop.corp.lab\` returns a CNAME to www.corp.lab and then an A record. How many records did the resolver follow to get the address?
A: Two. First the **CNAME** (shop is an alias for www), and then the **A** record of www, which holds the address.
:::

### Different tools look in different places
The lookup tools don't all take the same path, and you need to know which one does what:
- \`dig\` asks a DNS server directly. It ignores /etc/hosts, and it doesn't use the search list unless you add \`+search\`.
- \`getent hosts\` uses exactly the same path as ssh, curl and ping (nsswitch, /etc/hosts, then DNS with the search list).
- \`nslookup\` uses the search list but ignores /etc/hosts.

When these tools disagree, the disagreement itself is the clue. For example, if \`getent\` and \`dig\` give different addresses, that points straight at /etc/hosts. The resolver tracer below runs the simulator's resolver step by step, so you can watch this happen.

:::practice
Q: \`getent hosts files01\` fails, but \`dig files01.corp.lab\` returns an address. Which difference between the two tools is the most likely explanation?
A: getent tries the search list, so "files01" becomes files01.<search domain>. If the **search domain in resolv.conf is wrong or missing**, getent never asks for files01.corp.lab, while dig was given the full name. Compare with \`getent hosts files01.corp.lab\`.
Q: Which tool should you use to see what an application such as ssh will actually get for a name, and why?
A: \`getent hosts NAME\`, because it uses the same path as applications do (nsswitch, /etc/hosts, DNS with the search list). dig only shows you what one DNS server says.
:::
`,

  deployment: [
    {
      id: 'sockets',
      platform: 'Linux: sockets and TCP',
      summary: 'Start a throw-away TCP service, look at listening sockets and connections, and capture a complete TCP conversation. Best done with two real VMs (or two terminals); the steps marked as simulated also work in the sandbox.',
      prerequisites: ['Two Linux machines (or two terminals), with netcat-openbsd and tcpdump installed.'],
      steps: [
        { title: 'Start a listener', command: 'nc -l -k 0.0.0.0 9000', what: 'netcat (`nc`) opens a listening TCP socket on port 9000 on every address (0.0.0.0) and prints whatever clients send. `-k` keeps it listening after a client disconnects.', why: 'This gives you a tiny server whose behaviour you fully control, so you can watch a socket being bound, a connection being accepted and then closed.', expected: '(waits for connections)' },
        { title: 'Inspect listening sockets', command: 'sudo ss -tlnp', what: '`ss` lists sockets: `-t` TCP only, `-l` listening sockets, `-n` show numbers instead of names, `-p` show the owning process (needs root).', why: 'The Local Address column shows where the program listens. 0.0.0.0 means every address; 127.0.0.1 means only this machine can connect. If there is no line for a port, clients get "Connection refused".', expected: 'LISTEN 0 1 0.0.0.0:9000 0.0.0.0:* users:(("nc",pid=2210,fd=3))', simulated: true },
        { title: 'Capture while connecting', command: 'sudo tcpdump -i eth0 -n "tcp port 9000"\n# from the other host:\nprintf hello | nc -q1 server 9000', what: 'tcpdump prints every packet to or from port 9000. From the other host, netcat connects, sends "hello" and closes. In the capture, `[S]` is the SYN, `[S.]` the SYN-ACK, `[.]` an ACK, `[P.]` data being pushed, and `[F.]` a FIN.', why: 'Seeing the handshake, your own data and the close on the wire turns the theory above into something you can recognise in any capture.', expected: 'IP 10.0.10.25.51514 > 10.0.20.10.9000: Flags [S], seq 1520034, ... length 0\nIP 10.0.20.10.9000 > 10.0.10.25.51514: Flags [S.], seq 99102, ack 1520035, ... length 0\nIP 10.0.10.25.51514 > 10.0.20.10.9000: Flags [.], ack 1, ... length 0\nIP 10.0.10.25.51514 > 10.0.20.10.9000: Flags [P.], seq 1:6, ack 1, ... length 5\nIP 10.0.10.25.51514 > 10.0.20.10.9000: Flags [F.], seq 6, ack 1, ... length 0' },
        { title: 'Connection refused vs timed out', command: 'nc -zv -w 5 server 9001     # nothing listening\nnc -zv -w 5 server 3306     # dropped by a firewall', what: '`-z` only tests whether a connection can be made, `-v` prints the result, `-w 5` gives up after 5 seconds. The two ports fail in two different ways.', why: '"Refused" means a reset came back: the server is reachable but nothing listens on that port. "Timed out" means nothing came back at all: look for a firewall or a routing problem instead.', expected: 'nc: connect to server port 9001 (tcp) failed: Connection refused\nnc: connect to server port 3306 (tcp) failed: Connection timed out' },
        { title: 'See established connections', command: 'ss -tn state established', what: 'Lists the TCP connections that are currently open, with the address and port at each end.', why: 'Each line is one 5-tuple. This shows who is connected to a service right now, for example which clients have SSH sessions open.', expected: 'Recv-Q Send-Q Local Address:Port Peer Address:Port\n0      0      10.0.20.10:22      10.0.10.25:51514', simulated: true },
      ],
    },
    {
      id: 'resolver',
      platform: 'Linux: resolver configuration',
      summary: 'Check and set how a Debian host turns names into addresses. On Ubuntu, a local service called systemd-resolved manages /etc/resolv.conf for you; use `resolvectl` there instead of editing the file.',
      prerequisites: ['A Debian 12 VM.'],
      steps: [
        { title: 'Read the resolver configuration', command: 'cat /etc/nsswitch.conf | grep hosts\ncat /etc/resolv.conf\ncat /etc/hosts', what: 'Shows the order of lookup sources (nsswitch.conf), the DNS servers, search domains and options (resolv.conf), and the static name entries (/etc/hosts).', why: 'These three small files completely decide what `getaddrinfo()` does, so they are the first place to look when names behave strangely.', expected: 'hosts:          files dns\nsearch corp.lab\nnameserver 10.0.10.53', simulated: true },
        { title: 'Resolve like an application', command: 'getent hosts srv01\ngetent hosts srv01.corp.lab', what: 'Looks the names up through NSS, exactly like a program would: /etc/hosts first, then DNS with the search list.', why: 'This is the answer ssh, curl and ping will get, so test with this rather than with dig when you want to know what an application sees.', expected: '10.0.20.10      srv01.corp.lab', simulated: true },
        { title: 'Ask DNS directly', command: 'dig srv01.corp.lab\ndig @10.0.10.53 srv01.corp.lab +short\ndig www.corp.lab', what: 'dig sends a question straight to a DNS server and prints the full answer: the status (NOERROR, NXDOMAIN, SERVFAIL), the flags (aa = authoritative), the server that answered and any CNAME chain. `@10.0.10.53` picks the server; `+short` prints only the result.', why: 'Comparing dig with getent separates "the DNS server gives a wrong answer" from "this host does something else", such as an /etc/hosts entry.', expected: ';; ->>HEADER<<- opcode: QUERY, status: NOERROR\nwww.corp.lab.  3600 IN CNAME srv01.corp.lab.\nsrv01.corp.lab. 3600 IN A 10.0.20.10', simulated: true },
        { title: 'Tune timeouts', command: 'sudo nano /etc/resolv.conf\n\nsearch corp.lab\nnameserver 10.0.10.53\nnameserver 10.0.10.54\noptions timeout:2 attempts:2 rotate', what: 'Lists two DNS servers, waits 2 seconds per try, goes round the servers twice, and with `rotate` spreads the first query over both servers.', why: 'With the defaults (5 seconds, 2 attempts), a dead first server makes every single lookup wait 10 seconds, which feels like the whole system is slow.', expected: '' },
      ],
    },
    {
      id: 'windows-dns',
      platform: 'Windows',
      summary: 'The same client-side checks on Windows, with PowerShell.',
      prerequisites: ['Windows 10/11 or Windows Server, with PowerShell.'],
      steps: [
        { title: 'Resolve like an application', command: 'Resolve-DnsName srv01.corp.lab\nResolve-DnsName srv01.corp.lab -DnsOnly -Server 10.0.10.53', what: 'The first command uses the Windows DNS client the way applications do: hosts file, cache, then DNS with the suffix search list. `-DnsOnly -Server` skips the hosts file and cache and asks one server directly.', why: 'It is the same distinction as getent versus dig on Linux: what applications see versus what the DNS server says.', expected: 'Name             Type TTL  Section IPAddress\nsrv01.corp.lab   A    3600 Answer  10.0.20.10' },
        { title: 'Cache and sockets', command: 'Get-DnsClientCache | Select-Object -First 5\nipconfig /flushdns\nGet-NetTCPConnection -State Listen', what: 'Shows a few entries from the DNS client cache, clears the cache, and lists the TCP ports this computer listens on.', why: 'Windows remembers both answers and "name does not exist" results for a while. After a DNS fix, an old cache entry can keep the problem alive until it expires or you flush it.', expected: 'Successfully flushed the DNS Resolver Cache.' },
      ],
    },
  ],

  configIntro: `
Most transport-layer settings belong to the applications themselves, because each program decides which address and port it listens on. On top of that, a few kernel parameters control timing and port ranges. Name resolution on Linux is a separate matter: it's controlled by three small files.

The resolver tracer below runs the simulator's resolver against the lab, so you can see each step for any name you type.
`,

  configFiles: [
    {
      platform: 'Linux',
      items: [
        { path: '/etc/nsswitch.conf', purpose: '"hosts: files dns": the order in which sources are asked for names.' },
        { path: '/etc/hosts', purpose: 'Fixed name-to-address entries, checked before DNS.' },
        { path: '/etc/resolv.conf', purpose: 'nameserver (up to 3), search domains, and options such as timeout, attempts, ndots and rotate.' },
        { path: '/proc/sys/net/ipv4/tcp_syn_retries', purpose: 'How many times an unanswered SYN is resent before connect() gives up (default 6, about 127 s).' },
        { path: '/proc/sys/net/ipv4/ip_local_port_range', purpose: 'The range of ephemeral source ports (default 32768 60999).' },
        { path: 'Service configs (sshd ListenAddress, nginx listen, …)', purpose: 'Which address and port each program listens on.' },
      ],
    },
  ],

  directives: [
    { name: 'listen / ListenAddress / bind', compiledDefault: 'usually 0.0.0.0 and ::', recommended: 'Only the addresses clients use', explanation: 'The address a service listens on. 0.0.0.0 means every IPv4 address of the machine; 127.0.0.1 means loopback only, which only the machine itself can reach.', security: 'Listening on loopback hides a service from the network, which is useful when a local proxy sits in front of it. Listening everywhere exposes it on every interface.' },
    { name: 'nameserver', compiledDefault: '127.0.0.1 if none', recommended: 'Two or more reachable servers', explanation: 'The DNS servers to ask, in order (at most 3).', security: 'Clients believe whatever these servers answer, so use servers you control.' },
    { name: 'search', compiledDefault: 'local domain', recommended: 'Your internal domain(s)', explanation: 'Domain suffixes the resolver adds to short names ("srv01" becomes "srv01.corp.lab").', security: 'A long search list multiplies the number of queries and can turn a typo into an unexpected host.' },
    { name: 'options ndots:N', compiledDefault: '1', recommended: '1 (5 in Kubernetes pods)', explanation: 'Names with fewer dots than N are tried with the search domains first.', security: 'A high ndots sends external names through every search domain first: slower, and it leaks the names you look up to your internal DNS.' },
    { name: 'options timeout:N attempts:N', compiledDefault: '5 / 2', recommended: '1–2 / 2', explanation: 'How long to wait for each answer, and how many rounds to make over all servers.', security: 'Shorter timeouts make a dead DNS server less painful.' },
    { name: 'hosts: files dns (nsswitch.conf)', compiledDefault: 'files dns', recommended: 'files dns (plus sss/ldap if used)', explanation: 'The order of name lookup sources.', security: 'An entry in /etc/hosts silently overrides DNS, which makes forgotten entries a common cause of "wrong server" problems.' },
    { name: 'net.ipv4.tcp_syn_retries', compiledDefault: '6', recommended: 'default', explanation: 'How long connect() keeps resending an unanswered SYN.', security: 'Lowering it makes failures appear sooner, but can break connections over slow links.' },
  ],

  troubleshootingIntro: `
### Check the name first, then the connection, then the application
When a program can't connect to a server by name, three different things could be wrong, and you check each one differently. Work through them in this order, because each step depends on the one before it.

1. **Which address does the name give?** Run \`getent hosts NAME\` (that's what applications see) and \`dig NAME\` (that's what DNS says). If they disagree, look at /etc/hosts and the search list. If neither gives an address, look at /etc/resolv.conf and the DNS server.
2. **Can a TCP connection be made?** Run \`nc -zv -w 5 HOST PORT\`. If it succeeds, the network path and the listener are fine, and the problem is inside the application (wrong password, wrong URL, and so on). "Connection refused" means nothing listens on that address and port (or a firewall rejected the connection with a reset). "Timed out" means the packets are being dropped somewhere along the way.
3. **Is the service listening where you think it is?** Run \`ss -tlnp\` on the server and check both the address and the port. A service that listens on 127.0.0.1 can only be reached from the server itself.
4. **What actually travels on the wire?** Run \`tcpdump -n port PORT\` on the client and on the server. You're looking for a SYN with no SYN-ACK (dropped), an RST (refused), or ICMP error messages.

:::practice
Q: \`getent hosts app01.corp.lab\` returns an address and \`nc -zv -w 5 app01.corp.lab 8443\` succeeds, but the application still reports "login failed". Which part do you investigate?
A: The **application** itself. The name resolves and the TCP connection works, so the network and the listener are fine. Look at credentials, URLs and the application's logs.
Q: \`nc -zv -w 5 10.0.20.50 5432\` times out. tcpdump on 10.0.20.50 shows nothing arriving. Where is the problem?
A: On the **path** before the server. A firewall on a router (or the client's own output chain) drops the SYN, or the route is wrong. Either way, the server never saw the packet.
:::

### Scoring engines: web and DNS checks
In competitions such as CCDC, a **scoring engine** tests your services automatically, and many monitoring tools work the same way. Most of them are written in the Go language.

It helps to know exactly what the two common checks do. The **web check** makes **one GET request**, doesn't follow redirects, usually ignores certificate problems, then compares the status code and looks for a specific word on the page. The **DNS check** sends **one UDP query** straight to your DNS server and compares the address in the answer.

The status wording varies from one engine to the next. The **Error** line, though, is Go's own error text, and it tells you which layer failed:

| Engine error | Layer | What it tells you | First check |
|---|---|---|---|
| \`Get "http://…": dial tcp IP:80: connect: connection refused\` | Transport | The server answered with a reset: nothing listens on port 80 (nginx stopped or failed to start, or listens elsewhere) | \`systemctl status nginx\`, \`nginx -t\`, \`ss -tlnp\` |
| "check timed out" (web or DNS) | Network / firewall | No answer at all: a firewall drop rule, no route back, or the host is down. For DNS: is **UDP** port 53 allowed, not just TCP? | \`nft list ruleset\`, \`ip route\`, \`dig @SERVER NAME\` |
| \`dial tcp: lookup NAME on NS:53: no such host\` / \`server misbehaving\` | DNS | The engine could not turn the name into an address (NXDOMAIN or SERVFAIL). The web server was never contacted | \`dig NAME\` (look at status:) |
| \`expected status code 200, got 403\` | Application | nginx answered but refused: usually file permissions, since nginx's worker processes run as www-data | \`tail /var/log/nginx/error.log\`, \`namei -l FILE\` |
| \`expected status code 200, got 301\` / \`404\` | Application | A redirect the engine does not follow, or a missing page | \`curl -i URL\` (without -L) |
| \`expected content "…" not found in the page\` | Content | 200 OK but the wrong page: defaced, the default page, or the wrong server block answered | \`curl URL\`, \`ls -l\` the web root, compare with a backup |
| DNS: \`expected 10.0.20.10, got …\` | DNS data | The server answered with the wrong record | the zone file, \`dig @SERVER NAME\` |
| DNS: \`server answered SERVFAIL\` | DNS server | The zone did not load: a single bad line makes the server reject the whole file | \`journalctl -u named\`, \`named-checkzone\` |
| DNS: \`read udp …->IP:53: read: connection refused\` | DNS server | ICMP port unreachable came back: nothing listens on UDP 53 there (named is stopped) | \`systemctl status named\`, \`ss -ulnp\` |

Keep in mind that a check that gets **200 with the wrong content** fails exactly as surely as one that times out. So test with the same request the engine makes (\`curl -sS -i URL\`, \`dig @SERVER NAME\`), and don't stop at "is the service running?". You can practise all of these in the **Scored services** tickets.

:::practice
Q: A scoring engine reports \`expected status code 200, got 403\` for your web check. Is nginx running? Where do you look first?
A: nginx **is** running (it answered). A 403 usually means file permissions, so read nginx's error.log and check the path with \`namei -l FILE\` (the workers run as www-data).
Q: The DNS check reports "check timed out", but \`dig @SERVER NAME\` from the server itself works. What do you check?
A: The firewall on the DNS server for **UDP 53** from the engine's network (TCP alone isn't enough), and the route back to the engine.
:::
`,

  errorMap: [
    { message: 'Name or service not known', layer: 'DNS', meaning: 'Every name the resolver tried came back NXDOMAIN ("does not exist"), and /etc/hosts has no entry either.', firstCheck: 'dig NAME; check the spelling and the search domains' },
    { message: 'Temporary failure in name resolution', layer: 'DNS', meaning: 'No usable answer at all: the DNS server is unreachable, does not answer in time, or answers SERVFAIL.', firstCheck: 'cat /etc/resolv.conf; dig NAME (look at status and communication errors); dig @OTHER-SERVER NAME' },
    { message: 'Connection refused', layer: 'Transport', meaning: 'A reset (RST) came back: no program listens on that address and port (or it listens only on 127.0.0.1), or a firewall rule rejects the connection.', firstCheck: 'ss -tlnp on the server' },
    { message: 'Connection timed out', layer: 'Transport / network', meaning: 'The SYN was sent several times and nothing ever came back.', firstCheck: 'tcpdump on both ends; firewalls; the return route' },
    { message: 'Works by IP, fails by name', layer: 'DNS', meaning: 'The connection itself is fine; turning the name into an address fails or gives the wrong address.', firstCheck: 'getent hosts NAME vs dig NAME' },
    { message: 'lookup NAME on IP:53: server misbehaving', layer: 'DNS', meaning: 'This is how Go programs (scoring engines and many tools) report a SERVFAIL or REFUSED answer: the DNS server answered but could not resolve the name.', firstCheck: 'dig @IP NAME (status:); journalctl -u named on the server' },
    { message: 'Works on the server (localhost), refused remotely', layer: 'Socket binding', meaning: 'The service listens on 127.0.0.1 only, so only the server itself can reach it.', firstCheck: 'ss -tlnp: the Local Address column' },
  ],

  scenarioIds: ['net-dns-resolvconf', 'net-hosts-override', 'net-nginx-loopback', 'ssh-dns-zone-error', 'ssh-config-typo', 'fw-no-established', 'score-web-forbidden', 'score-web-defaced', 'score-dns-hijack', 'score-dns-servfail', 'score-dns-firewall'],
  assessmentId: 'transport',
  references: [
    { title: 'RFC 9293: Transmission Control Protocol', url: 'https://www.rfc-editor.org/rfc/rfc9293' },
    { title: 'RFC 768: User Datagram Protocol', url: 'https://www.rfc-editor.org/rfc/rfc768' },
    { title: 'RFC 6298: Computing TCP\'s Retransmission Timer', url: 'https://www.rfc-editor.org/rfc/rfc6298' },
    { title: 'RFC 1034 / 1035: Domain Names', url: 'https://www.rfc-editor.org/rfc/rfc1035' },
    { title: 'RFC 6335: Service Name and Port Number procedures (IANA registry)', url: 'https://www.rfc-editor.org/rfc/rfc6335' },
    { title: 'resolv.conf(5) and nsswitch.conf(5)', url: 'https://man7.org/linux/man-pages/man5/resolv.conf.5.html' },
    { title: 'tcp(7): Linux TCP parameters', url: 'https://man7.org/linux/man-pages/man7/tcp.7.html' },
  ],
};
