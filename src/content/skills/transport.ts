import type { Skill } from '../types';

// Core skills of the TCP, UDP and DNS lesson. Lab: ws01 10.0.10.25, ws02 10.0.10.100 (DHCP),
// srv01 10.0.20.10 (sshd, nginx), ns1 10.0.10.53 (authoritative for corp.lab), search corp.lab.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'transport-read-ss',
    title: 'Read ss output to say what listens where and who can reach it',
    why: 'Before you blame the network for "cannot connect", you need to know whether the service is listening at all, and on which address. ss answers that in one line per socket.',
    teach: `
\`ss\` lists the kernel's sockets. The options you'll use most are \`-t\` (TCP), \`-u\` (UDP), \`-l\` (listening sockets only), \`-n\` (numbers instead of service names) and \`-p\` (the owning process, which needs root). So \`sudo ss -tlnp\` answers "which programs wait for TCP connections, and where?".

Read each line like this:
1. **State**: LISTEN for a TCP socket that waits for connections. UDP has no connections, so a UDP socket that waits for datagrams shows **UNCONN**.
2. **Local Address:Port**: where the program listens. This is the column that matters most.
   - \`0.0.0.0:22\` means port 22 on **every** IPv4 address the machine has.
   - \`127.0.0.1:8080\` means **loopback only**: only programs on the same machine can connect.
   - \`10.0.20.10:5432\` means only connections to that one address are accepted.
3. **Peer Address:Port**: for a listening socket this is \`0.0.0.0:*\` (anyone). For an open connection it's the other end.
4. **Process**: the program's name and PID, so you know which service owns the port.

Why does the address matter so much? A socket matches an address **and** a port. If nginx listens on 127.0.0.1:80 and a client connects to 10.0.20.10:80, no socket matches, and the kernel answers with a reset: "Connection refused", even though nginx is running.

To see current connections rather than listeners, use \`ss -tn state established\`. Each line is one 5-tuple: the local address and port, and the peer's. That's how you find out which client is connected to which service right now.

One limit to keep in mind: ss tells you what the server offers. A firewall can still drop traffic to a port that is listening, so a LISTEN line proves the service side only.
`,
    example: {
      problem: 'On srv01 (10.0.20.10), `sudo ss -tlnp` prints the lines below. Which of these services can alice reach from ws01 (assume no firewall)?\n```\nState  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\nLISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:(("sshd",pid=414,fd=3))\nLISTEN 0      511    127.0.0.1:8080     0.0.0.0:*         users:(("node",pid=902,fd=18))\nLISTEN 0      244    10.0.20.10:5432    0.0.0.0:*         users:(("postgres",pid=530,fd=6))\n```',
      steps: [
        'sshd listens on **0.0.0.0:22**, every IPv4 address of srv01, so ws01 can connect to 10.0.20.10:22.',
        'node listens on **127.0.0.1:8080**. Only programs on srv01 itself can reach it. From ws01, a connection to 10.0.20.10:8080 matches no socket, so srv01\'s kernel answers RST: "Connection refused".',
        'postgres listens on **10.0.20.10:5432**, the address ws01 uses, so that connection is accepted.',
        'If the node service should be reachable, its configuration must bind it to 0.0.0.0 (or to 10.0.20.10) and it must be restarted.',
      ],
      answer: 'ws01 can reach sshd (22) and postgres (5432). The node service on 8080 listens on loopback only, so ws01 gets "Connection refused".',
    },
    drills: [
      {
        id: 'transport-read-ss-d1', kind: 'text', level: 'beginner', concepts: ['svc.listening'], learn: ['lesson/transport/skills', 'lesson/transport/deploy'],
        prompt: 'Type the ss command that lists listening **TCP** sockets with numeric ports and the process that owns each one.',
        accept: ['ss -tlnp', /^(sudo\s+)?ss\s+-(?=[tlnp]*t)(?=[tlnp]*l)(?=[tlnp]*n)(?=[tlnp]*p)[tlnp]{4}$/, /^(sudo\s+)?ss(?=.*\s-t(\s|$))(?=.*\s-l(\s|$))(?=.*\s-n(\s|$))(?=.*\s-p(\s|$))(\s+-[tlnp]){4}$/],
        placeholder: 'command',
        explanation: '`-t` TCP, `-l` listening, `-n` numeric, `-p` process. The letters can come in any order, and you need root (sudo) to see other users\' processes.',
      },
      {
        id: 'transport-read-ss-d2', kind: 'multi', level: 'beginner', concepts: ['svc.listening'], learn: ['lesson/transport/skills', 'lesson/transport/config'],
        prompt: 'These sockets listen on srv01 (10.0.20.10). Which of them can ws01 connect to at 10.0.20.10, with no firewall in the way? Select all that apply.',
        exhibit: 'LISTEN 0 128  0.0.0.0:22        0.0.0.0:*  users:(("sshd",...))\nLISTEN 0 511  10.0.20.10:443    0.0.0.0:*  users:(("nginx",...))\nLISTEN 0 511  127.0.0.1:6379    0.0.0.0:*  users:(("redis-server",...))\nLISTEN 0 80   127.0.0.1:3306    0.0.0.0:*  users:(("mariadbd",...))',
        options: [
          { text: 'sshd on port 22', correct: true },
          { text: 'nginx on port 443', correct: true },
          { text: 'redis-server on port 6379', misconception: '127.0.0.1 is loopback: only programs on srv01 itself can connect. ws01 gets "Connection refused".' },
          { text: 'mariadbd on port 3306', misconception: 'It also listens on 127.0.0.1 only, so a connection to 10.0.20.10:3306 matches no socket.' },
        ],
        explanation: '0.0.0.0 covers every address of the machine, and 10.0.20.10 is the address ws01 uses. Sockets bound to 127.0.0.1 are reachable from the server itself only.',
      },
      {
        id: 'transport-read-ss-d3', kind: 'text', level: 'intermediate', concepts: ['svc.listening'], learn: ['lesson/transport/skills', 'lesson/transport/internals'],
        prompt: 'In `ss -ulnp` output, which word appears in the State column for a UDP socket that is waiting for datagrams (such as named on port 53)?',
        accept: ['UNCONN'], placeholder: 'state',
        explanation: 'UDP has no connections and no LISTEN state, so ss shows a waiting UDP socket as UNCONN (unconnected), for example `UNCONN 0 0 0.0.0.0:67` for dhcpd.',
      },
      {
        id: 'transport-read-ss-d4', kind: 'text', level: 'intermediate', concepts: ['svc.listening', 'tcp.handshake'], learn: ['lesson/transport/skills', 'lesson/transport/deploy'],
        prompt: 'On srv01, `ss -tn state established` prints the lines below. Which client address has an **SSH** session open?',
        exhibit: 'Recv-Q Send-Q Local Address:Port Peer Address:Port\n0      0      10.0.20.10:443     10.0.10.25:51514\n0      0      10.0.20.10:22      10.0.10.100:40872\n0      0      10.0.20.10:443     10.0.10.100:40880',
        accept: ['10.0.10.100'], placeholder: 'a.b.c.d',
        explanation: 'SSH is port 22, so look for the line whose local port is 22. Its peer is 10.0.10.100 (ws02) using source port 40872. The other two lines are HTTPS connections to port 443.',
      },
    ],
  },
  {
    id: 'transport-refused-timeout',
    title: 'Tell "Connection refused" from "Connection timed out" and say where to look',
    why: 'These two errors point in opposite directions: one says the machine answered, the other says nothing answered. Reading them correctly decides whether you look at the service or at the path.',
    teach: `
Every TCP connection starts with a SYN. What comes back, and how fast, tells you how far the SYN got.

1. **A SYN-ACK comes back**: something listens. The handshake completes and the problem, if any, is in the application.
2. **A reset (RST) comes back at once**: the SYN reached a live machine, and its **kernel** answered because no socket matches that address and port. The client prints **"Connection refused"** (ECONNREFUSED) immediately. A firewall rule that rejects \`with tcp reset\` looks the same.
3. **Nothing comes back**: the client resends the SYN, waiting 1, 2, 4, 8 … seconds (each wait twice the last), and finally prints **"Connection timed out"** (ETIMEDOUT). Something dropped the SYN, or the SYN-ACK, silently: a firewall drop rule, a missing return route, or a machine that is down.

So "refused" means the path works and you look at the **service** (\`ss -tlnp\` on the server). "Timed out" means you look at the **path**: firewalls, routes in both directions, \`tcpdump\` on each end.

How long does a timeout take? \`net.ipv4.tcp_syn_retries\` (default 6) is the number of resends. Add one wait per resend, doubling from 1 second, plus a final wait of the same doubling for an answer to the last SYN. With 6: 1 + 2 + 4 + 8 + 16 + 32 + 64 = 127 seconds. A quick way to check: the total is 2 to the power of (retries + 1), minus 1. Most programs give up sooner because they set their own timeout (\`nc -w\`, \`curl -m\`, \`ssh -o ConnectTimeout\`).

When a timeout happens, a capture on both ends narrows it down: a SYN that never arrives at the server was dropped on the way there; a SYN-ACK that leaves the server but never reaches the client was lost on the way back.
`,
    example: {
      problem: 'A host has `net.ipv4.tcp_syn_retries = 4`. `nc -zv 10.0.20.10 8443` (no `-w`) hangs and then fails. How long does it take, what is the message, and where do you look?',
      steps: [
        'Four retries means five SYNs in total: the first one plus four resends.',
        'The waits between them double from 1 second: 1, 2, 4 and 8 seconds.',
        'After the last SYN the kernel waits once more, again doubled: 16 seconds.',
        'Total: 1 + 2 + 4 + 8 + 16 = **31 seconds** (check: 2⁵ − 1 = 31). The message is "Connection timed out".',
        'No answer at all means something on the path dropped the SYN or the SYN-ACK. Capture on srv01 (`tcpdump -n port 8443`) to see whether the SYN arrives.',
      ],
      answer: 'About 31 seconds, then "Connection timed out". Look for a firewall drop or a routing problem, not at the service.',
    },
    drills: [
      {
        id: 'transport-refused-timeout-d1', kind: 'single', level: 'beginner', concepts: ['tcp.handshake'], learn: ['lesson/transport/skills', 'lesson/transport/troubleshoot'],
        prompt: '`curl http://10.0.20.10:8080/` from ws01 hangs for about two minutes and then fails with "Connection timed out". Which explanation fits?',
        options: [
          { text: 'A firewall between ws01 and srv01 (or on srv01) drops the SYN', correct: true },
          { text: 'Nothing listens on port 8080 on srv01', misconception: 'Then srv01\'s kernel would answer RST at once and curl would print "Connection refused" immediately.' },
          { text: 'The service listens on 127.0.0.1:8080 only', misconception: 'That also produces an immediate RST ("Connection refused"), because no socket matches 10.0.20.10:8080.' },
        ],
        explanation: 'A timeout means nothing came back at all, so the SYN (or the reply) was silently dropped on the path. A closed port or a loopback-only listener is answered with a reset.',
      },
      {
        id: 'transport-refused-timeout-d2', kind: 'text', level: 'intermediate', concepts: ['tcp.handshake'], learn: ['lesson/transport/skills', 'lesson/transport/internals'],
        prompt: 'A client has `net.ipv4.tcp_syn_retries = 5`. After how many **seconds** does an unanswered connect() give up, using the lesson\'s model (waits doubling from 1 second, plus a final wait)?',
        accept: ['63', '63s', '63 s', '~63'], placeholder: 'seconds',
        explanation: 'Five resends give five waits between the six SYNs (1 + 2 + 4 + 8 + 16) plus a final 32-second wait: 1 + 2 + 4 + 8 + 16 + 32 = 63 seconds. Check: 2⁶ − 1 = 63.',
      },
      {
        id: 'transport-refused-timeout-d3', kind: 'multi', level: 'intermediate', concepts: ['tcp.handshake', 'svc.listening'], learn: ['lesson/transport/skills', 'lesson/transport/internals'],
        prompt: 'Which situations make a client print **"Connection refused"**? Select all that apply.',
        options: [
          { text: 'No program listens on the destination port', correct: true },
          { text: 'The service listens on 127.0.0.1 and the client connects to the server\'s network address', correct: true },
          { text: 'A firewall rule on the server rejects the port with a TCP reset', correct: true },
          { text: 'A firewall on a router drops the SYN', misconception: 'A drop sends nothing back, so the client keeps resending SYNs and finally reports "Connection timed out".' },
          { text: 'The server\'s reply has no route back to the client', misconception: 'The SYN-ACK is lost on the way back, so from the client\'s side nothing ever arrives: a timeout, not a refusal.' },
        ],
        explanation: '"Refused" always means an RST arrived: the server\'s kernel found no matching socket, or a reject rule sent the reset on its behalf. Anything silent ends in a timeout.',
      },
      {
        id: 'transport-refused-timeout-d4', kind: 'single', level: 'advanced', concepts: ['tcp.handshake', 'net.routing'], learn: ['lesson/transport/skills', 'lesson/transport/troubleshoot'],
        prompt: 'ssh from ws01 to srv01 times out. tcpdump on ws01 shows the SYN going out repeatedly and nothing coming back. tcpdump on srv01 shows each SYN arriving and a SYN-ACK leaving. Where is the problem?',
        options: [
          { text: 'On the way back: a wrong return route or a firewall between srv01 and ws01 (ws01\'s own input chain included) loses the SYN-ACK', correct: true },
          { text: 'sshd is not listening on srv01', misconception: 'srv01 answers with SYN-ACK, which only happens when a socket listens on that port. A missing listener would send RST.' },
          { text: 'A firewall drops the SYN on the way to srv01', misconception: 'The SYN reaches srv01, as its capture shows. The loss happens after srv01 answers.' },
        ],
        explanation: 'Capturing at both ends splits the path in two. The SYN arrives and the SYN-ACK leaves, so the reply is lost between srv01 and ws01: check srv01\'s route back, firewalls on the path, and ws01\'s input chain.',
      },
    ],
  },
  {
    id: 'transport-seq-ack',
    title: 'Work out sequence and acknowledgement numbers in a TCP capture',
    why: 'Sequence and acknowledgement numbers show which bytes arrived and which were lost. You need them to read any tcpdump or Wireshark trace beyond the handshake.',
    teach: `
TCP numbers every **byte** it sends, not every packet. Each side starts from its own random **Initial Sequence Number** (ISN). To keep the numbers readable, Wireshark shows them **relative** to the ISN, so the SYN is 0 and the first data byte is 1. tcpdump prints the real ISN on the SYN and counts the later segments from it, so there too the first data byte is 1.

1. A segment's **sequence number** (seq) is the number of its first byte.
2. The other side's **acknowledgement number** (ack) is the number of the **next byte it expects**, which means "I have everything before this". So for a segment with seq *s* carrying *n* bytes, the full acknowledgement is **s + n**.
3. The **SYN** and **FIN** flags each count as one byte, even though they carry no data. That's why the SYN-ACK acknowledges ISN + 1, and why a FIN at seq *s* is acknowledged with *s* + 1.
4. If the sender gets no acknowledgement for some bytes within its timeout, it assumes they were lost and **sends them again**, starting from the first byte that was not acknowledged.

Reading tcpdump: \`seq 1:6\` means the segment holds bytes 1 up to (not including) 6, so 5 bytes, matching \`length 5\`. The \`ack\` field is the next byte this side expects from the other. Flags are shown as \`[S]\` (SYN), \`[S.]\` (SYN-ACK), \`[.]\` (ACK only), \`[P.]\` (data pushed, with ACK) and \`[F.]\` (FIN with ACK).

Each direction has its own numbering. A client's seq values count the client's bytes; the server's ack values count the same bytes from the server's side. Keep the two directions apart and the arithmetic is one addition.
`,
    example: {
      problem: 'Here is the client side of a short exchange (relative numbers). Which ack does the server send after each client segment?\n```\nIP 10.0.10.25.51514 > 10.0.20.10.9000: Flags [S], seq 0, length 0\nIP 10.0.10.25.51514 > 10.0.20.10.9000: Flags [P.], seq 1:6, ack 1, length 5\nIP 10.0.10.25.51514 > 10.0.20.10.9000: Flags [F.], seq 6, ack 1, length 0\n```',
      steps: [
        'The SYN has seq 0 and counts as one byte, so the SYN-ACK carries **ack 1**.',
        'The data segment starts at 1 and carries 5 bytes (1:6). The server acknowledges 1 + 5 = **ack 6**.',
        'The FIN sits at seq 6 and counts as one byte, so the server acknowledges **ack 7**.',
        'The client\'s `ack 1` in its own segments means it expects the server\'s first byte at 1: the server has sent only its SYN so far.',
      ],
      answer: 'ack 1 for the SYN, ack 6 for the 5 data bytes, ack 7 for the FIN.',
    },
    drills: [
      {
        id: 'transport-seq-ack-d1', kind: 'text', level: 'beginner', concepts: ['tcp.handshake'], learn: ['lesson/transport/skills', 'lesson/transport/internals'],
        prompt: 'A segment has sequence number **2001** and carries **500** bytes. Which acknowledgement number confirms that everything arrived?',
        accept: ['2501'], placeholder: 'number',
        explanation: 'ack = first byte + length = 2001 + 500 = 2501, the next byte the receiver expects.',
      },
      {
        id: 'transport-seq-ack-d2', kind: 'text', level: 'beginner', concepts: ['tcp.handshake'], learn: ['lesson/transport/skills', 'lesson/transport/internals'],
        prompt: 'tcpdump shows the client sending `Flags [P.], seq 1:449, ack 1, length 448` (an HTTP request). Which ack number does the server send back when it has received it all?',
        accept: ['449'], placeholder: 'number',
        explanation: '`seq 1:449` means bytes 1 up to (not including) 449: 448 bytes. The next byte the server expects is 449, so it sends ack 449.',
      },
      {
        id: 'transport-seq-ack-d3', kind: 'text', level: 'intermediate', concepts: ['tcp.handshake'], learn: ['lesson/transport/skills', 'lesson/transport/internals'],
        prompt: 'The same client then closes: `Flags [F.], seq 449, ack 1201, length 0`. Which ack number does the server use to acknowledge the FIN?',
        accept: ['450'], placeholder: 'number',
        explanation: 'A FIN carries no data but counts as one byte. It sits at seq 449, so the server acknowledges 449 + 1 = 450.',
      },
      {
        id: 'transport-seq-ack-d4', kind: 'single', level: 'intermediate', concepts: ['tcp.handshake'], learn: ['lesson/transport/skills', 'lesson/transport/internals'],
        prompt: 'A server sent bytes 1 to 3000 in three segments. The latest ACK from the client says **ack 1001**, and no further ACK arrives before the retransmission timer runs out. What does the server send again?',
        options: [
          { text: 'The data starting at byte 1001', correct: true },
          { text: 'All data from byte 1', misconception: 'ack 1001 confirms every byte before 1001, so bytes 1–1000 arrived and need no resending.' },
          { text: 'Nothing: it closes the connection with FIN', misconception: 'A missing acknowledgement makes TCP retransmit. FIN is sent only when the application closes the connection.' },
        ],
        explanation: 'The acknowledgement number marks the first byte the client has not received. The server resends from there (1001), because everything before it is confirmed.',
      },
    ],
  },
  {
    id: 'transport-trace-resolution',
    title: 'Predict which names the resolver tries and what the program reports',
    why: 'A wrong search domain, a forgotten /etc/hosts entry or a dead DNS server each break name resolution in a different way. Predicting the resolver\'s steps tells you which one you are looking at.',
    teach: `
glibc's stub resolver (\`getaddrinfo()\`) follows a fixed procedure, driven by three files.

1. **/etc/nsswitch.conf** decides the sources. With \`hosts: files dns\`, **/etc/hosts** is checked first. If the name is there, that answer is used and DNS is never asked.
2. **Which candidate names?** resolv.conf's \`search\` line lists domains to append, and \`ndots\` (default 1) decides the order:
   - fewer dots than ndots (\`srv01\` has 0): try each search domain first, in order (\`srv01.corp.lab.\`), and the name as typed last;
   - at least ndots dots (\`www.example.com\` has 2): try the name as typed first, then the search domains;
   - a trailing dot (\`srv01.corp.lab.\`) marks the name as complete, and no search domain is added.
3. **Ask the servers.** Each candidate goes to the nameservers in the order listed, waiting \`timeout\` seconds for each and making \`attempts\` rounds.
4. **Act on the answer**:
   - NOERROR with an address: done.
   - **NXDOMAIN** (the name does not exist): move on to the next candidate.
   - **No answer from any server** (every query timed out): stop at once. The program reports "Temporary failure in name resolution" (EAI_AGAIN).
   - **SERVFAIL**: glibc notes it and tries the remaining candidates. If none of them gives an address, the program reports "Temporary failure in name resolution", not "Name or service not known", because one answer was unknown rather than "does not exist".
   - every candidate NXDOMAIN: "Name or service not known".

Why does a timeout stop the search? With no answer at all, the resolver can't tell whether the name exists, and the next query would most likely go unanswered too. Only a definite "does not exist" proves that the next candidate is worth asking.

To predict a lookup, write the candidate list down first, then mark the answer for each one in order.
`,
    example: {
      problem: 'ws01\'s resolv.conf has `search corp.lab dev.corp.lab` and `nameserver 10.0.10.53`; /etc/hosts has no entry for build01. The only record is build01.dev.corp.lab. What happens for `ssh build01`?',
      steps: [
        'nsswitch says `files dns`, so /etc/hosts is checked first. No entry, so DNS is next.',
        '"build01" has 0 dots, fewer than ndots (1), so the search domains come first: **build01.corp.lab.**, then **build01.dev.corp.lab.**, then **build01.** last.',
        'ns1 answers NXDOMAIN for build01.corp.lab. That is a definite "does not exist", so the resolver moves to the next candidate.',
        'ns1 answers NOERROR with an address for build01.dev.corp.lab. The resolver stops there and ssh connects to that address.',
      ],
      answer: 'Two DNS lookups: build01.corp.lab (NXDOMAIN), then build01.dev.corp.lab (answered). ssh connects to its address.',
    },
    drills: [
      {
        id: 'transport-trace-resolution-d1', kind: 'text', level: 'beginner', concepts: ['dns.resolution'], learn: ['lesson/transport/skills', 'lesson/transport/internals'],
        prompt: 'resolv.conf has `search dev.corp.lab corp.lab` with the default ndots, and /etc/hosts has no matching entry. Which name does the resolver ask DNS for **first** when you run `ssh build01`?',
        accept: ['build01.dev.corp.lab', 'build01.dev.corp.lab.'], placeholder: 'name',
        explanation: '"build01" has fewer dots than ndots (1), so the search domains are tried first, in the order listed. dev.corp.lab comes first.',
      },
      {
        id: 'transport-trace-resolution-d2', kind: 'single', level: 'beginner', concepts: ['dns.resolution'], learn: ['lesson/transport/skills', 'lesson/transport/internals'],
        prompt: 'With `search corp.lab` and the default ndots of 1, which name is tried first for `curl https://www.example.com/`?',
        options: [
          { text: 'www.example.com.', correct: true },
          { text: 'www.example.com.corp.lab.', misconception: 'Search domains come first only for names with fewer dots than ndots. www.example.com has 2 dots, at least ndots, so it is tried as typed first.' },
          { text: 'Both at the same time', misconception: 'The resolver tries candidates one after another and stops at the first answer.' },
        ],
        explanation: 'The name has 2 dots, which is not fewer than ndots (1), so it is tried as typed. www.example.com.corp.lab. would only be tried if that first lookup returned NXDOMAIN.',
      },
      {
        id: 'transport-trace-resolution-d3', kind: 'single', level: 'intermediate', concepts: ['dns.resolution'], learn: ['lesson/transport/skills', 'lesson/transport/internals'],
        prompt: 'resolv.conf has `search corp.lab` and one nameserver. A firewall on the way silently drops every DNS query, so the server **never answers**. What does `ssh app01` report?',
        options: [
          { text: '"Temporary failure in name resolution" after the timeouts, and app01. on its own is never tried', correct: true },
          { text: 'It tries app01. next, and reports "Name or service not known"', misconception: 'Only a definite NXDOMAIN moves the resolver on to the next candidate. With no answer at all, it cannot tell whether app01.corp.lab exists, so it stops.' },
          { text: '"Connection refused"', misconception: 'That is a TCP error. ssh never gets as far as connecting, because it has no address.' },
        ],
        explanation: 'No answer from any server stops the search with EAI_AGAIN, shown as "Temporary failure in name resolution". The fix is on the path to the DNS server: find what drops UDP and TCP port 53.',
      },
      {
        id: 'transport-trace-resolution-d4', kind: 'order', level: 'intermediate', concepts: ['dns.resolution'], learn: ['lesson/transport/skills', 'lesson/transport/internals'],
        prompt: 'ws01 has `hosts: files dns`, `search corp.lab dev.corp.lab` and the default ndots. The only DNS record is app01.dev.corp.lab. Put the steps of `getent hosts app01` in order.',
        items: ['Look for "app01" in /etc/hosts', 'Ask DNS for app01.corp.lab.: NXDOMAIN', 'Ask DNS for app01.dev.corp.lab.: an address comes back', 'Return that address to getent'],
        explanation: 'Files first, then the search domains in the order listed (the short name has fewer dots than ndots). The first NXDOMAIN moves on; the first answer ends the lookup, so app01. on its own is never asked.',
      },
      {
        id: 'transport-trace-resolution-d5', kind: 'text', level: 'advanced', concepts: ['dns.resolution'], learn: ['lesson/transport/skills', 'lesson/transport/config'],
        prompt: 'A Kubernetes pod has `search default.svc.cluster.local svc.cluster.local cluster.local` and `options ndots:5`. It looks up **api.example.com**, which exists only under that exact name. How many candidate names does the resolver try in total, the successful one included?',
        accept: ['4', 'four'], placeholder: 'number',
        explanation: 'api.example.com has 2 dots, fewer than ndots (5), so the three search domains are tried first (each NXDOMAIN), and the name as typed comes fourth. That is why a high ndots slows down external lookups.',
      },
    ],
  },
  {
    id: 'transport-dns-tools',
    title: 'Read a dig answer and choose between dig and getent',
    why: 'When names misbehave you need to know whether the DNS server is wrong or the client does something else. dig and getent answer different questions, and comparing them points at the cause.',
    teach: `
Start by choosing the right tool for the question.
- \`getent hosts NAME\` resolves the way applications do: nsswitch, **/etc/hosts**, then DNS **with** the search list. Use it to see what ssh or curl will get.
- \`dig NAME\` asks one DNS server directly. It ignores /etc/hosts and doesn't add search domains (unless you give \`+search\`). Use it to see what DNS says. \`dig @SERVER NAME\` picks the server; \`+short\` prints only the result.
- \`nslookup\` uses the search list but also ignores /etc/hosts.

Then read dig's output in four places:
1. **status** in the \`->>HEADER<<-\` line: NOERROR (it worked), NXDOMAIN (the name does not exist), SERVFAIL (the server should know but something is broken, often a zone that failed to load), REFUSED (the server won't answer this question for you).
2. **flags**: \`aa\` means the answer is **authoritative**, from a server that holds the zone. Without it, the answer came from another server's data, possibly a cache.
3. **ANSWER SECTION**: the records. A CNAME is an alias, and dig shows the chain, ending in the A record that holds the address.
4. **SERVER** near the end: which server actually answered, and over which port.

When the tools disagree, the difference is the clue: getent and dig give different addresses for the same full name, so look at /etc/hosts. getent fails for a short name while dig works for the full name, so look at the search line.
`,
    example: {
      problem: 'Read this output from ws01:\n```\n$ dig www.corp.lab\n;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4182\n;; flags: qr aa rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1\n\n;; ANSWER SECTION:\nwww.corp.lab.\t\t3600\tIN\tCNAME\tsrv01.corp.lab.\nsrv01.corp.lab.\t\t3600\tIN\tA\t10.0.20.10\n\n;; SERVER: 10.0.10.53#53(10.0.10.53) (UDP)\n```',
      steps: [
        'status: **NOERROR**, so the name exists and the server answered.',
        'flags include **aa**, so the server holds the corp.lab zone: an authoritative answer.',
        'The answer is a chain: www.corp.lab is a **CNAME** for srv01.corp.lab, whose **A** record is 10.0.20.10. Both records may be cached for 3600 seconds.',
        'The SERVER line shows **10.0.10.53** (ns1) answered on port 53 over UDP.',
      ],
      answer: 'ns1 answered authoritatively: www.corp.lab is an alias for srv01.corp.lab, which is 10.0.20.10.',
    },
    drills: [
      {
        id: 'transport-dns-tools-d1', kind: 'single', level: 'beginner', concepts: ['dns.zone'], learn: ['lesson/transport/skills', 'lesson/transport/internals'],
        prompt: '`dig wiki.corp.lab` shows `status: NXDOMAIN` with the `aa` flag, from 10.0.10.53. What does that tell you?',
        options: [
          { text: 'ns1, which holds the corp.lab zone, says the name does not exist: the record is missing', correct: true },
          { text: 'The zone failed to load on ns1', misconception: 'A zone that fails to load gives SERVFAIL. NXDOMAIN with aa is a definite answer from a working zone.' },
          { text: 'ns1 is unreachable', misconception: 'An unreachable server gives no answer at all (dig reports a timeout). Here ns1 answered.' },
        ],
        explanation: 'NXDOMAIN is the authoritative "no such name". Add the record to the zone (and raise the SOA serial) if wiki should exist.',
      },
      {
        id: 'transport-dns-tools-d2', kind: 'single', level: 'intermediate', concepts: ['dns.resolution'], learn: ['lesson/transport/skills', 'lesson/transport/internals'],
        prompt: 'On ws01 (`search corp.lab`), `getent hosts srv01` prints 10.0.20.10, but `dig srv01` shows status NXDOMAIN. Why the difference?',
        options: [
          { text: 'dig does not add search domains, so it asked for "srv01." on its own, which does not exist', correct: true },
          { text: 'ns1 has two different records for srv01', misconception: 'Both lookups would then return an address. The difference is in which name each tool asked for.' },
          { text: 'getent used a cached answer', misconception: 'getent has no cache of its own. It added the search domain and found srv01.corp.lab.' },
        ],
        explanation: 'getent resolves like an application, appending corp.lab. dig sends the name exactly as typed unless you add +search, so compare dig srv01.corp.lab instead.',
      },
      {
        id: 'transport-dns-tools-d3', kind: 'multi', level: 'intermediate', concepts: ['dns.resolution'], learn: ['lesson/transport/skills', 'lesson/transport/internals'],
        prompt: 'Which of these look-ups ignore an entry in **/etc/hosts**? Select all that apply.',
        options: [
          { text: 'dig srv01.corp.lab', correct: true },
          { text: 'nslookup srv01.corp.lab', correct: true },
          { text: 'getent hosts srv01.corp.lab', misconception: 'getent follows nsswitch.conf, so with "hosts: files dns" it reads /etc/hosts first, like applications do.' },
          { text: 'ping srv01.corp.lab', misconception: 'ping resolves through getaddrinfo(), which reads /etc/hosts first.' },
        ],
        explanation: 'dig and nslookup talk to a DNS server directly. Everything that uses the system resolver (getent, ping, ssh, curl) sees /etc/hosts first.',
      },
      {
        id: 'transport-dns-tools-d4', kind: 'text', level: 'intermediate', concepts: ['dns.resolution', 'dns.zone'], learn: ['lesson/transport/skills', 'lesson/transport/deploy'],
        prompt: 'Type the dig command that asks **10.0.10.53** directly for **srv01.corp.lab** and prints only the result.',
        accept: [
          'dig @10.0.10.53 srv01.corp.lab +short',
          /^dig(?=.*\s@10\.0\.10\.53(\s|$))(?=.*\ssrv01\.corp\.lab\.?(\s|$))(?=.*\s\+short(\s|$))(\s+(@10\.0\.10\.53|srv01\.corp\.lab\.?|\+short|a|in))+$/,
        ],
        placeholder: 'command',
        explanation: '`@10.0.10.53` chooses the server and `+short` trims the output to the answer (10.0.20.10). dig accepts the three parts in any order.',
      },
      {
        id: 'transport-dns-tools-d5', kind: 'text', level: 'advanced', concepts: ['dns.zone'], learn: ['lesson/transport/skills', 'lesson/transport/internals'],
        prompt: 'In dig\'s output, which two-letter flag in the `flags:` line shows that the answer came from a server that holds the zone?',
        accept: ['aa'], placeholder: 'flag',
        explanation: '`aa` stands for authoritative answer. A server that answers from its cache or from another server\'s data leaves it out.',
      },
    ],
  },
];
