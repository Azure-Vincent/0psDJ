import type { Skill } from '../types';

// Core skills of the time synchronisation lesson. Lab: ext01 203.0.113.80 (stratum 1, GPS),
// rtr01 10.0.10.1 running chrony 4.3 (stratum 2, serves 10.0.10.0/24, 10.0.20.0/24, 10.0.30.0/24),
// Debian clients with systemd-timesyncd and NTP=rtr01.corp.lab (ws01 10.0.10.25).

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'ntp-offset-delay',
    title: 'Work out offset and delay from the four NTP timestamps',
    why: 'Every NTP number you read (Offset, Delay, "System clock wrong by") comes from this calculation. Knowing it tells you what an offset really means, and why an asymmetric path can make a correct clock look wrong.',
    teach: `
One NTP exchange produces four timestamps. Two come from the client's clock and two from the server's clock:

- **T1**: the client sends the request (client clock).
- **T2**: the server receives it (server clock).
- **T3**: the server sends the reply (server clock).
- **T4**: the client receives the reply (client clock).

From these the client computes two values:

1. **Delay** = (T4 − T1) − (T3 − T2). T4 − T1 is the whole round trip as the client saw it. T3 − T2 is the time the server held the request. What is left is time on the network. Each difference uses only one clock, so the clocks' disagreement cancels out.
2. **Offset** = ((T2 − T1) + (T3 − T4)) / 2. This is how far the server's clock is ahead of the client's. A **positive** offset means the client is **behind** and must move forward. A negative offset means the client is ahead.

Why does the offset formula work? T2 − T1 is "offset plus the outbound travel time", and T3 − T4 is "offset minus the return travel time". Averaging them cancels the travel time, **as long as both directions take equally long**. NTP cannot measure the two directions separately, so it assumes they are equal.

3. When the path is **asymmetric** (a slow upload, a queue in one direction), the travel times do not cancel. The calculated offset is then wrong by half the difference between the two directions, even if both clocks are perfect.

Work in seconds with three decimals and convert to milliseconds at the end. That keeps the signs straight, and the sign is the part people get wrong.
`,
    example: {
      problem: 'ws01 asks rtr01 for the time. The timestamps are T1 = 100.000, T2 = 100.250, T3 = 100.252, T4 = 100.062 (seconds). Work out the delay and the offset, and say which way ws01 must move its clock.',
      steps: [
        'Round trip as ws01 saw it: T4 − T1 = 100.062 − 100.000 = **0.062 s**.',
        'Time rtr01 held the request: T3 − T2 = 100.252 − 100.250 = **0.002 s**.',
        'Delay = 0.062 − 0.002 = **0.060 s** (60 ms on the network, there and back).',
        'Offset: T2 − T1 = 0.250 and T3 − T4 = 100.252 − 100.062 = 0.190. Their sum is 0.440, halved **0.220 s**.',
        'The offset is positive, so rtr01\'s clock is ahead: ws01 is **220 ms behind** and must move forward.',
      ],
      answer: 'Delay 60 ms, offset +220 ms: ws01 is 220 ms behind rtr01 and corrects its clock forwards.',
    },
    drills: [
      {
        id: 'ntp-offset-delay-d1', kind: 'text', level: 'beginner', concepts: ['ntp.sync'], learn: ['lesson/ntp/skills', 'lesson/ntp/internals'],
        prompt: 'T1 = 50.000, T2 = 50.010, T3 = 50.013, T4 = 50.033 (seconds). What is the round-trip **delay** in milliseconds?',
        accept: ['30', '30ms', '30 ms', '0.030', '0.03', '0.030 s', '0.03 s'], placeholder: 'ms',
        explanation: 'Delay = (T4 − T1) − (T3 − T2) = 0.033 − 0.003 = 0.030 s, which is 30 ms.',
      },
      {
        id: 'ntp-offset-delay-d2', kind: 'single', level: 'beginner', concepts: ['ntp.sync'], learn: ['lesson/ntp/skills'],
        prompt: '`timedatectl timesync-status` on a client shows `Offset: -1.250s`. What does that mean?',
        options: [
          { text: 'The client\'s clock is 1.25 s ahead of the server and must go back', correct: true },
          { text: 'The client\'s clock is 1.25 s behind the server and must go forward', misconception: 'The offset is server minus client. A negative value means the server is behind the client, so the client is the one that is ahead.' },
          { text: 'The network delay to the server is 1.25 s', misconception: 'Delay is a separate value (the Delay line). Offset is the clock difference, not travel time.' },
        ],
        explanation: 'Offset = server time minus client time. Negative means the client is ahead, so the correction moves its clock back by 1.25 s.',
      },
      {
        id: 'ntp-offset-delay-d3', kind: 'text', level: 'intermediate', concepts: ['ntp.sync'], learn: ['lesson/ntp/skills', 'lesson/ntp/internals'],
        prompt: 'T1 = 20.000, T2 = 19.510, T3 = 19.512, T4 = 20.022 (seconds). What is the **offset** in milliseconds? Include the sign.',
        accept: ['-500', '-500ms', '-500 ms', '-0.5', '-0.500', '-0.5 s', '-0.500 s'], placeholder: 'ms',
        explanation: 'T2 − T1 = −0.490 and T3 − T4 = −0.510. The sum is −1.000, halved −0.500 s. The client is 500 ms ahead of the server. (The delay is 0.022 − 0.002 = 20 ms.)',
      },
      {
        id: 'ntp-offset-delay-d4', kind: 'text', level: 'advanced', concepts: ['ntp.sync'], learn: ['lesson/ntp/skills', 'lesson/ntp/internals'],
        prompt: 'Client and server clocks are **exactly equal**. The request takes 40 ms to reach the server, and the reply takes 10 ms to come back. The server answers instantly. What offset, in milliseconds, will the client calculate?',
        accept: ['15', '+15', '15ms', '15 ms', '+15 ms', '0.015', '+0.015'], placeholder: 'ms',
        explanation: 'Take T1 = 0: then T2 = T3 = 0.040 and T4 = 0.050. Offset = (0.040 + (0.040 − 0.050)) / 2 = 0.015 s. The real offset is 0, so the asymmetry (40 − 10 = 30 ms) produced an error of half of it, 15 ms.',
      },
    ],
  },
  {
    id: 'ntp-strata-leap',
    title: 'Read a reply\'s stratum and leap status to judge whether its time is usable',
    why: 'A client can get answers and still never synchronise. Reading the stratum and leap fields tells you whether the server you depend on has good time itself, or is telling you to ignore it.',
    teach: `
Every NTP reply carries more than the time. Two fields tell you whether that time can be trusted.

1. **Stratum** is the distance from a reference clock. A reference clock (GPS, atomic) is stratum 0. A server attached to it is stratum 1. Each server that follows another adds one: a server that follows a stratum-n server announces stratum n + 1. In the lab: GPS 0, ext01 1, rtr01 2, the clients 3.
2. **Stratum 16** is special: it means "unsynchronised". It is not a very distant server, it is a server that has no usable source at all.
3. The **leap indicator** normally says whether a leap second is coming. Value **3** ("alarm", shown as "not synchronized" by timesyncd and "Not synchronised" by chrony) means the server's clock is not synchronised.
4. Leap 3 together with stratum 16 means **"do not use my time"**. A well-behaved client ignores that server and keeps its own clock unsynchronised.
5. The **reference ID** says what the server itself follows. For an IPv4 source it is that address written as 8 hex digits, one pair per octet. \`CB007150\` is CB.00.71.50 = 203.0.113.80. A reference ID of \`00000000\` means it follows nothing.

Why this matters: a server that has lost its upstream still answers every request. Nothing times out, nothing looks blocked. The only sign is in these fields. So when a client shows replies but stays unsynchronised, you move one link up the chain, to the server's own upstream.
`,
    example: {
      problem: 'ws01 shows "System clock synchronized: no", and its log has no timeouts. You run:\n```\n$ timedatectl timesync-status\n       Server: 10.0.10.1 (rtr01.corp.lab)\n         Leap: not synchronized\n      Stratum: 16\n Packet count: 5\n```\nWhat is wrong, and where do you look?',
      steps: [
        '`Server: 10.0.10.1` and `Packet count: 5`: replies from rtr01 arrive, so the path and rtr01\'s firewall and allow list are fine.',
        '`Leap: not synchronized` with `Stratum: 16` is rtr01 saying it has no good time. ws01 is right to ignore it.',
        'So the broken link is above rtr01: its own upstream. Next step on rtr01: `chronyc tracking` and `chronyc sources`.',
      ],
      answer: 'rtr01 answers but is unsynchronised itself (leap 3, stratum 16). Check rtr01\'s upstream with chronyc tracking and chronyc sources.',
    },
    drills: [
      {
        id: 'ntp-strata-leap-d1', kind: 'text', level: 'beginner', concepts: ['ntp.sync'], learn: ['lesson/ntp/skills', 'lesson/ntp/internals'],
        prompt: 'A server follows a server that announces stratum 3. Which stratum does it announce to its own clients?',
        accept: ['4', 'four', 'stratum 4'], placeholder: 'number',
        explanation: 'Each level adds one: following a stratum-3 server makes this one stratum 4.',
      },
      {
        id: 'ntp-strata-leap-d2', kind: 'single', level: 'beginner', concepts: ['ntp.sync'], learn: ['lesson/ntp/skills', 'lesson/ntp/internals'],
        prompt: 'A reply says **stratum 16**. What does that tell the client?',
        options: [
          { text: 'The server is not synchronised and its time must not be used', correct: true },
          { text: 'The server is 16 hops from a reference clock, so its time is usable but less accurate', misconception: 'Stratum 16 is a reserved value meaning "unsynchronised", not a real distance. Real chains are only a few levels deep.' },
          { text: 'The server is overloaded and the client should retry', misconception: 'Stratum describes the server\'s source of time, not its load.' },
        ],
        explanation: 'Stratum 16 (with leap indicator 3) is how a server says it has no usable source. Clients ignore it.',
      },
      {
        id: 'ntp-strata-leap-d3', kind: 'text', level: 'intermediate', concepts: ['ntp.sync'], learn: ['lesson/ntp/skills'],
        prompt: '`chronyc tracking` on a RHEL client shows `Reference ID    : 0A000A01`. Which IPv4 address is it following?',
        accept: ['10.0.10.1'], placeholder: 'a.b.c.d',
        explanation: 'Split into hex pairs: 0A 00 0A 01 = 10.0.10.1, rtr01.',
      },
      {
        id: 'ntp-strata-leap-d4', kind: 'multi', level: 'intermediate', concepts: ['ntp.sync'], learn: ['lesson/ntp/skills', 'lesson/ntp/troubleshoot'],
        prompt: 'Every client of rtr01 receives replies with "Leap: not synchronized". Which of these are consistent with that? Select all that apply.',
        options: [
          { text: 'rtr01\'s firewall now allows UDP 123 from the clients', correct: true },
          { text: 'rtr01 cannot reach 203.0.113.80 any more', correct: true },
          { text: '`chronyc tracking` on rtr01 shows "Leap status : Not synchronised"', correct: true },
          { text: 'chronyd on rtr01 is stopped', misconception: 'A stopped chronyd sends no NTP replies at all (the client times out or gets ICMP port unreachable). Here replies arrive.' },
          { text: 'rtr01 has no allow line for the clients\' network', misconception: 'chrony drops requests from networks it does not allow, without a reply. Clients that receive replies are allowed.' },
        ],
        explanation: 'Replies arriving proves the path, the firewall and the allow list work and chronyd runs. "Not synchronized" in them points to rtr01\'s own upstream.',
      },
    ],
  },
  {
    id: 'ntp-read-chronyc',
    title: 'Read chronyc sources to see which upstream is used and how reliable it is',
    why: 'On a time server, `chronyc sources` is the one screen that tells you whether it has good time and from where. You read it after every change and at the start of every "clients are drifting" ticket.',
    teach: `
\`chronyc sources\` prints one line per configured source:
\`\`\`
MS Name/IP address         Stratum Poll Reach LastRx Last sample
===============================================================================
^* 203.0.113.80                  1   6   377    35   +120us[ +150us] +/-  900us
\`\`\`

1. **M** (first character) is the mode: \`^\` a server, \`=\` a peer, \`#\` a local reference clock.
2. **S** (second character) is the state. \`*\` means the source is **selected**: the clock is following it. \`+\` means it is acceptable and combined with the selected one. \`?\` means connectivity is lost or no reply has been usable yet. \`x\` means chronyd considers it a falseticker (its time disagrees with the others).
3. **Stratum** is the source's own stratum.
4. **Poll** is the polling interval as a power of two, in seconds: 6 means 2⁶ = 64 s, 10 means 1024 s.
5. **Reach** is a record of the last eight polls, shown in **octal**. Each bit is one poll, 1 if it was answered. 377 octal is 11111111 in binary: all eight answered. 0 means none answered. After a restart it climbs 1, 3, 7, 17, 37, 77, 177, 377 as answers arrive.
6. **LastRx** is how many seconds ago the last good sample arrived, and **Last sample** is the measured offset.

The healthy line for a server has \`^*\` and Reach 377. A line with \`^?\` and Reach 0 is a source that never answered: wrong address, DNS name that does not resolve, or a blocked outbound path. Then \`chronyc tracking\` shows "Leap status : Not synchronised" and the journal "Can't synchronise: no selectable sources".
`,
    example: {
      problem: 'rtr01\'s clients started drifting. On rtr01:\n```\n$ chronyc sources\nMS Name/IP address         Stratum Poll Reach LastRx Last sample\n===============================================================================\n^? 203.0.113.8                   0   6     0     -     +0ns[   +0ns] +/-    0ns\n```\nWhat do you conclude?',
      steps: [
        'Only one source, and its state is `?`: chronyd has no usable sample from it.',
        'Reach 0 in octal: none of the last eight polls got an answer. LastRx `-`: never.',
        'The address is 203.0.113.8, but the provider\'s server is 203.0.113.80. A typo in the `server` line explains a source that has never answered.',
        'With no selectable source, rtr01 is unsynchronised and tells its clients so (leap 3, stratum 16). Fix the `server` line in /etc/chrony/chrony.conf and restart chrony.',
      ],
      answer: 'rtr01\'s only source never answered (^?, Reach 0) because the server line has the wrong address, 203.0.113.8 instead of 203.0.113.80.',
    },
    drills: [
      {
        id: 'ntp-read-chronyc-d1', kind: 'single', level: 'beginner', concepts: ['ntp.sync'], learn: ['lesson/ntp/skills', 'lesson/ntp/operate'],
        prompt: 'Which `chronyc sources` line shows the source the clock is following right now?',
        options: [
          { text: '^* 203.0.113.80   1   6   377', correct: true },
          { text: '^+ 203.0.113.81   1   6   377', misconception: '`+` means acceptable and combined, but not the selected source. The selected one has `*`.' },
          { text: '^? 203.0.113.82   0   6     0', misconception: '`?` with Reach 0 is a source that never answered. It cannot be followed.' },
          { text: '^x 203.0.113.83   1   6   377', misconception: '`x` marks a falseticker: chronyd ignores it because its time disagrees with the others.' },
        ],
        explanation: 'The second character is the state, and `*` marks the selected source.',
      },
      {
        id: 'ntp-read-chronyc-d2', kind: 'text', level: 'intermediate', concepts: ['ntp.sync'], learn: ['lesson/ntp/skills'],
        prompt: 'A source line shows **Poll 10**. How many seconds are there between polls?',
        accept: ['1024', '1024 s', '1024s', '1024 seconds'], placeholder: 'seconds',
        explanation: 'Poll is a power of two: 2¹⁰ = 1024 s, a little over 17 minutes.',
      },
      {
        id: 'ntp-read-chronyc-d3', kind: 'text', level: 'intermediate', concepts: ['ntp.sync'], learn: ['lesson/ntp/skills'],
        prompt: 'A few minutes after `systemctl restart chrony`, a source shows **Reach 17**. How many polls have been answered so far?',
        accept: ['4', 'four'], placeholder: 'number',
        explanation: 'Reach is octal. 17 octal is 001 111 in binary: four 1 bits, the last four polls. Every poll since the restart was answered, and it will reach 377 after eight.',
      },
      {
        id: 'ntp-read-chronyc-d4', kind: 'single', level: 'advanced', concepts: ['ntp.sync', 'fw.path'], learn: ['lesson/ntp/skills', 'lesson/ntp/troubleshoot'],
        prompt: 'rtr01\'s only source is `server ntp.example.net iburst`. `chronyc sources` shows `^? 203.0.113.80 0 6 0`. `getent hosts ntp.example.net` returns 203.0.113.80, which is correct. What is the most likely cause?',
        options: [
          { text: 'Outbound UDP 123 from rtr01 to 203.0.113.80 is blocked, or the replies are', correct: true },
          { text: 'The name ntp.example.net does not resolve', misconception: 'chronyc shows the resolved address 203.0.113.80, and getent confirms it. Resolution works.' },
          { text: 'rtr01 has no allow line for its own clients', misconception: 'allow lines decide who rtr01 serves. They do not affect rtr01 asking its own upstream.' },
          { text: 'The source is a falseticker', misconception: 'A falseticker is marked `x` and has answered. Reach 0 means no answers at all.' },
        ],
        explanation: 'The name resolves to the right address, but none of the last eight polls was answered. That leaves the path: an outbound rule, NAT or the provider\'s side. tcpdump on rtr01 shows whether requests leave and replies return.',
      },
    ],
  },
  {
    id: 'ntp-step-slew',
    title: 'Predict whether a clock will be stepped or slewed, and how long a slew takes',
    why: 'A large clock error can take hours to disappear, or be fixed in one jump that confuses running software. Knowing which will happen tells you whether to wait, intervene with `chronyc makestep`, or warn the database team.',
    teach: `
A client that knows its error corrects it in one of two ways:

- **Step**: set the clock to the right time at once. Fast, but time can jump backwards, and logs, timers and databases notice.
- **Slew**: run the clock slightly fast or slow until the error is gone. Time stays smooth, but it is slow: chronyd slews at most **83 ms per second** of real time.

chronyd decides with the \`makestep THRESHOLD LIMIT\` directive:

1. Is there a \`makestep\` line? Without one, chronyd **never** steps: it only slews.
2. Is the error larger than THRESHOLD (seconds)? If not, it slews.
3. Is this one of the first LIMIT clock updates since chronyd started? If yes, it steps. If not, it slews. A LIMIT of -1 means "at any time".
4. For a slew, estimate the time: error divided by 0.083. A 30 s error takes about 30 / 0.083 ≈ 360 s, six minutes.

The Debian default is \`makestep 1 3\`: step errors above one second, but only during the first three updates, which normally means right after boot. That is the safe compromise: big jumps happen before applications are running, and later corrections are smooth.

systemd-timesyncd has no such setting: it steps large errors and slews small ones.

If chronyd is slewing a large error that you need gone now (for example Kerberos is failing), \`chronyc makestep\` forces a step once.
`,
    example: {
      problem: 'srv02 runs chronyd with `makestep 1 3` and has been up for a month. After its hypervisor was suspended, the clock is **12 seconds behind**. What will chronyd do, and how long will it take?',
      steps: [
        'There is a makestep line, and 12 s is above the 1 s threshold.',
        'But the server has been up for a month, so chronyd is far past its first 3 updates. makestep no longer allows a step.',
        'So chronyd slews, at up to 83 ms per second.',
        '12 / 0.083 ≈ **145 s**, roughly two and a half minutes.',
        'If those 2.5 minutes matter, `chronyc makestep` steps the clock at once.',
      ],
      answer: 'chronyd slews, because the first three updates are long past. The 12 s error disappears in about 145 seconds (2.5 minutes).',
    },
    drills: [
      {
        id: 'ntp-step-slew-d1', kind: 'single', level: 'beginner', concepts: ['ntp.sync'], learn: ['lesson/ntp/skills', 'lesson/ntp/internals'],
        prompt: 'A VM boots with its clock 45 seconds behind. chronyd has `makestep 1 3`. What happens at its first clock update?',
        options: [
          { text: 'chronyd steps the clock 45 seconds forward', correct: true },
          { text: 'chronyd slews the error away over about 9 minutes', misconception: 'The error is above 1 s and this is the first update, inside the limit of 3. makestep allows a step here.' },
          { text: 'chronyd refuses the source because the error is too large', misconception: 'A large offset is exactly what makestep is for. chronyd only refuses sources that are unreachable or disagree with other sources.' },
        ],
        explanation: 'makestep 1 3 steps errors above 1 s during the first three updates, which is the boot case.',
      },
      {
        id: 'ntp-step-slew-d2', kind: 'text', level: 'intermediate', concepts: ['ntp.sync'], learn: ['lesson/ntp/skills', 'lesson/ntp/internals'],
        prompt: 'chronyd is slewing a **10-second** error at its maximum rate. About how many seconds will it take? (Whole seconds.)',
        accept: ['120', '121', '119', '120 s', '120s', '2 minutes', 'about 120'], placeholder: 'seconds',
        explanation: '10 / 0.083 ≈ 120 s. chronyd slews at most 83 ms per second, so each second of real time removes 0.083 s of error.',
      },
      {
        id: 'ntp-step-slew-d3', kind: 'single', level: 'intermediate', concepts: ['ntp.sync'], learn: ['lesson/ntp/skills'],
        prompt: 'A server\'s chrony.conf has **no** makestep line. It starts 20 minutes off. What happens?',
        options: [
          { text: 'chronyd slews, which takes about four hours', correct: true },
          { text: 'chronyd steps once at start, as every NTP client does', misconception: 'Without makestep, chronyd never steps on its own. Stepping is something you allow explicitly.' },
          { text: 'The clock stays 20 minutes off until someone runs date -s', misconception: 'chronyd does correct it, but only by slewing, which is slow.' },
        ],
        explanation: '1200 s / 0.083 ≈ 14 500 s, about four hours. That is why the Debian default includes makestep 1 3, and why `chronyc makestep` exists for the exceptions.',
      },
      {
        id: 'ntp-step-slew-d4', kind: 'text', level: 'advanced', concepts: ['ntp.sync', 'ad.kerberos'], learn: ['lesson/ntp/skills', 'lesson/ntp/operate'],
        prompt: 'A server fixed its NTP source, but chronyd is now slewing a 7-minute error and Kerberos logins keep failing. Type the command that makes chronyd step the clock now.',
        accept: [/^(sudo\s+)?chronyc\s+makestep$/], placeholder: 'command',
        explanation: '`chronyc makestep` steps the clock to the source\'s time once, regardless of the makestep directive. Running software sees time jump, so warn people first.',
      },
    ],
  },
  {
    id: 'ntp-find-broken-link',
    title: 'Find the broken link of the time chain from client and server evidence',
    why: 'Time faults stay invisible for days and then break Kerberos, TLS and logs at once. You need to say quickly whether the fault is the client, the path, the server\'s firewall, chrony\'s allow list or the upstream.',
    teach: `
Time flows down a chain: reference clock, upstream server, local server, client. Start at the client that is wrong and walk up, letting each piece of evidence rule links in or out.

1. **Client, \`timedatectl\`.** "NTP service: inactive" means NTP is switched off: \`timedatectl set-ntp true\`. "active" with "synchronized: no" means the client tries but gets nothing usable. Go on.
2. **Client, \`timedatectl timesync-status\` and the journal.** Replies with "Leap: not synchronized" mean the path and server access work, and the server lacks good time: jump to step 5. "Timed out waiting for reply" means no answer: step 3.
3. **Server, \`tcpdump -n udp port 123\`.** No requests arriving: routing or a firewall on the way. Requests arriving with no reply: step 4. ICMP port unreachable sent back: chronyd is not running (\`systemctl status chrony\`).
4. **Server, the allow list and the firewall.** Requests that arrive without a reply were dropped on the server, either by the host firewall (tcpdump sees packets before the firewall does) or by chronyd, which ignores requests its \`allow\` lines don't cover. \`chronyc accheck 10.0.30.25\` tells you whether chrony allows that address. If it says "Access denied", add an \`allow\` line. If it says "Access allowed", the host firewall is dropping them: check \`nft list ruleset\` for \`udp dport 123\`. (\`chronyc clients\` doesn't settle this: refused requests never appear in it, and its Drop column counts requests dropped by rate limiting.)
5. **Server, \`chronyc tracking\` and \`chronyc sources\`.** "Not synchronised" and a \`^?\` source with Reach 0: the upstream is unreachable or misconfigured.

The fix goes in the link you found: an \`allow 10.0.30.0/24\` line, a firewall rule, a corrected \`server\` line. Never set the client's clock by hand: it hides the cause and drifts again.
`,
    example: {
      problem: 'Only hosts in VLAN 30 (10.0.30.0/24) log "Timed out waiting for reply from 10.0.10.1:123". On rtr01, tcpdump shows their requests arriving, and:\n```\n# chronyc accheck 10.0.30.25\n208 Access allowed\n```\nWhere is the fault?',
      steps: [
        'Timeouts, so no reply at all: rtr01\'s upstream is not the issue (an unsynchronised server still replies).',
        'tcpdump shows the requests arriving at rtr01, so routing from VLAN 30 works.',
        'They get no reply, so they are dropped on rtr01: by the host firewall or by chronyd, which ignores requests its allow lines don\'t cover.',
        '`chronyc accheck 10.0.30.25` says **Access allowed**, so chrony would answer VLAN 30. The allow list is not the cause.',
        'That leaves rtr01\'s host firewall. Check `nft list ruleset` for a `udp dport 123` rule that covers VLAN 30\'s interface.',
      ],
      answer: 'rtr01\'s firewall drops VLAN 30\'s NTP requests before chronyd sees them. chrony\'s allow list is fine: accheck says access is allowed.',
    },
    drills: [
      {
        id: 'ntp-find-broken-link-d1', kind: 'single', level: 'beginner', concepts: ['ntp.sync', 'svc.systemd'], learn: ['lesson/ntp/skills', 'lesson/ntp/troubleshoot'],
        prompt: 'A client\'s NTP requests to rtr01 get **ICMP port unreachable** back. What do you check first on rtr01?',
        options: [
          { text: 'Whether chronyd is running: systemctl status chrony', correct: true },
          { text: 'chronyc sources, for the upstream', misconception: 'A server with a broken upstream still runs and still replies. Port unreachable means nothing listens on UDP 123.' },
          { text: 'The allow lines in chrony.conf', misconception: 'chrony drops requests it does not allow silently. It never sends ICMP port unreachable for them.' },
        ],
        explanation: 'The kernel sends ICMP port unreachable when no process listens on the UDP port. chronyd is stopped, crashed or failed to start (check the journal for "Invalid directive").',
      },
      {
        id: 'ntp-find-broken-link-d2', kind: 'text', level: 'intermediate', concepts: ['ntp.sync'], learn: ['lesson/ntp/skills', 'lesson/ntp/config'],
        prompt: 'tcpdump on rtr01 shows NTP requests from 10.0.30.25 arriving without replies, and `chronyc accheck 10.0.30.25` prints `209 Access denied`. Type the chrony.conf line that makes rtr01 serve the whole VLAN 30 network, 10.0.30.0/24.',
        accept: [/^allow\s+10\.0\.30\.0\/24$/], placeholder: 'chrony.conf line',
        explanation: 'accheck tests an address against chrony\'s allow and deny lines, and "Access denied" means chronyd ignores its requests. `allow 10.0.30.0/24`, then `systemctl restart chrony`, makes it serve that network.',
      },
      {
        id: 'ntp-find-broken-link-d3', kind: 'single', level: 'intermediate', concepts: ['ntp.sync'], learn: ['lesson/ntp/skills', 'lesson/ntp/troubleshoot'],
        prompt: 'ws01 shows "System clock synchronized: no" and "NTP service: inactive". What is the fix?',
        options: [
          { text: 'timedatectl set-ntp true', correct: true },
          { text: 'Add an allow line for 10.0.10.0/24 on rtr01', misconception: 'With the NTP service inactive, ws01 sends no requests at all. The server side is not involved yet.' },
          { text: 'Set the time with date -s and restart the client', misconception: 'A manual time drifts again. The client\'s NTP is switched off, so turn it on.' },
        ],
        explanation: '"inactive" means the client is not even trying. `timedatectl set-ntp true` enables and starts systemd-timesyncd.',
      },
      {
        id: 'ntp-find-broken-link-d4', kind: 'order', level: 'intermediate', concepts: ['ntp.sync', 'fw.path'], learn: ['lesson/ntp/skills', 'lesson/ntp/troubleshoot'],
        prompt: 'ws01 is unsynchronised and logs timeouts. Put the checks in the order that walks up the time chain from ws01.',
        items: [
          'timedatectl on ws01',
          'journalctl -u systemd-timesyncd on ws01',
          'tcpdump -n udp port 123 on rtr01',
          'chronyc accheck for ws01\'s address on rtr01',
          'chronyc sources on rtr01',
        ],
        explanation: 'Client state first, then what the client heard, then whether requests reach the server, then whether chrony\'s allow list admits the client, and last the server\'s own upstream.',
      },
      {
        id: 'ntp-find-broken-link-d5', kind: 'single', level: 'advanced', concepts: ['ntp.sync', 'ad.kerberos'], learn: ['lesson/ntp/skills', 'lesson/ntp/troubleshoot'],
        prompt: 'On Tuesday, kinit on several machines fails with "Clock skew too great". rtr01\'s journal shows "Can\'t synchronise: no selectable sources" since Friday. Why did the failures start only on Tuesday?',
        options: [
          { text: 'The clients drifted slowly after Friday and only passed the 5-minute Kerberos tolerance by Tuesday', correct: true },
          { text: 'Kerberos caches tickets for exactly four days', misconception: 'Ticket lifetimes are not what failed. The error is about the clock difference with the KDC.' },
          { text: 'rtr01 started sending wrong time on Tuesday', misconception: 'Since Friday rtr01 has been telling clients it is unsynchronised, and they ignore it. Their clocks run free and drift.' },
        ],
        explanation: 'Without synchronisation a clock drifts gradually. Nothing fails until the drift crosses a tolerance, here Kerberos\' 5 minutes. Fix rtr01\'s upstream, and the clients step back on their next good reply.',
      },
    ],
  },
];
