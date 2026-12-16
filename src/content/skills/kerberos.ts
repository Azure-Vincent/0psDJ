import type { Skill } from '../types';

// Core skills of the Kerberos and DNS service records lesson (MIT krb5 on Linux). Lab: realm
// CORP.LAB, KDC and kadmind on ns1 (also DNS for corp.lab), client ws01 (alice), server srv01
// 10.0.20.10 with /etc/krb5.keytab for host/srv01.corp.lab, rdns = false on every machine.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'kerberos-principal-names',
    title: 'Write principal names and the SRV records that locate a realm\'s KDC',
    why: 'Every kinit, kadmin and service lookup uses these names. A wrong case, a missing instance or a mistyped SRV name sends the request to a realm or principal that doesn\'t exist.',
    teach: `
**Principals** follow one pattern: \`primary[/instance]@REALM\`.
1. **The realm** is the DNS domain in capitals: corp.lab → \`CORP.LAB\`. Realm names are case-sensitive, so \`alice@corp.lab\` names a different, normally non-existent, realm.
2. **Users** have no instance: \`alice@CORP.LAB\`. **Admin identities** add the instance \`admin\`: \`alice/admin@CORP.LAB\`, a separate principal with its own password, which kadm5.acl can grant rights to (\`*/admin@CORP.LAB *\`).
3. **Services** use the service name as primary and the host's full DNS name as instance: \`host/srv01.corp.lab@CORP.LAB\` (SSH and general host services), \`HTTP/www.corp.lab@CORP.LAB\`, \`nfs/files01.corp.lab@CORP.LAB\`. Their keys live in the server's keytab.

**SRV records** tell clients where the KDC is when krb5.conf lists none. The name is \`_service._protocol.domain\`, and the domain is the realm in **lower case**:
- \`_kerberos._udp.corp.lab\` and \`_kerberos._tcp.corp.lab\`: the KDC, port 88.
- \`_kerberos-adm._tcp.corp.lab\`: kadmind, port 749.

The record data reads \`priority weight port target\`. \`host -t SRV _kerberos._udp.corp.lab\` prints \`... has SRV record 0 0 88 ns1.corp.lab.\`: priority 0, weight 0, port 88, host ns1.corp.lab. In a zone file the same record is \`_kerberos._udp IN SRV 0 0 88 kdc1\`, written relative to the zone's origin.
`,
    example: {
      problem: 'A new realm **EXAMPLE.ORG** has its KDC and kadmind on kdc1.example.org. An NFS server files01.example.org will use Kerberos. Which principal does the NFS server need, and which SRV records must the example.org zone publish?',
      steps: [
        'The service principal: service name, the host\'s FQDN as instance, the realm in capitals: **nfs/files01.example.org@EXAMPLE.ORG**.',
        'The SRV names use the realm in lower case, so the domain part is example.org.',
        'KDC over both transports: `_kerberos._udp.example.org` and `_kerberos._tcp.example.org`, each `0 0 88 kdc1.example.org.`',
        'kadmind: `_kerberos-adm._tcp.example.org`, `0 0 749 kdc1.example.org.`',
        'Check from a client: `host -t SRV _kerberos._udp.example.org` must answer before any kinit can work without kdc lines.',
      ],
      answer: 'The server needs nfs/files01.example.org@EXAMPLE.ORG in its keytab. The zone publishes _kerberos._udp and _kerberos._tcp (port 88) and _kerberos-adm._tcp (port 749), all pointing at kdc1.example.org.',
    },
    drills: [
      {
        id: 'kerberos-principal-names-d1', kind: 'text', level: 'beginner', concepts: ['ad.kerberos'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/what'],
        prompt: 'bob needs a separate administration identity in the realm CORP.LAB, matched by the ACL line `*/admin@CORP.LAB *`. Type its full principal name.',
        accept: ['bob/admin@CORP.LAB'], placeholder: 'principal',
        explanation: 'Admin identities add the instance admin to the user\'s name: bob/admin@CORP.LAB. It is a separate principal with its own password.',
      },
      {
        id: 'kerberos-principal-names-d2', kind: 'text', level: 'beginner', concepts: ['ad.kerberos'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/what'],
        prompt: 'A web application on portal.corp.lab will accept Kerberos (SPNEGO). Type the service principal it needs in the realm CORP.LAB.',
        accept: ['HTTP/portal.corp.lab@CORP.LAB', 'HTTP/portal.corp.lab'], placeholder: 'principal',
        explanation: 'Web services use the service name HTTP and the host\'s full DNS name: HTTP/portal.corp.lab@CORP.LAB.',
      },
      {
        id: 'kerberos-principal-names-d3', kind: 'text', level: 'intermediate', concepts: ['ad.dns', 'dns.zone'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/what'],
        prompt: 'kadmin on a client must find the **admin server** of CORP.LAB through DNS. Which SRV record name does it look up?',
        accept: ['_kerberos-adm._tcp.corp.lab', '_kerberos-adm._tcp.corp.lab.'], placeholder: '_service._proto.domain',
        explanation: 'kadmind is published as _kerberos-adm over TCP (port 749), under the realm in lower case.',
      },
      {
        id: 'kerberos-principal-names-d4', kind: 'single', level: 'intermediate', concepts: ['ad.dns'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/deploy'],
        prompt: '`host -t SRV _kerberos._tcp.corp.lab` prints `_kerberos._tcp.corp.lab has SRV record 10 0 88 kdc2.corp.lab.` What does the client learn?',
        options: [
          { text: 'A KDC is on kdc2.corp.lab, TCP port 88, with priority 10', correct: true },
          { text: 'A KDC is on kdc2.corp.lab, port 10', misconception: 'The fields are priority, weight, port, target. 10 is the priority; the port is 88.' },
          { text: 'kdc2.corp.lab is the admin server', misconception: 'The admin server is published under _kerberos-adm._tcp. _kerberos is the KDC.' },
        ],
        explanation: 'SRV data is priority weight port target. Lower priority values are tried first, so a KDC with priority 0 would be preferred to this one.',
      },
      {
        id: 'kerberos-principal-names-d5', kind: 'single', level: 'intermediate', concepts: ['ad.kerberos'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/what'],
        prompt: 'alice runs `kinit alice@corp.lab` on ws01. Which principal is she asking for?',
        options: [
          { text: 'alice in a realm called corp.lab, which is a different realm from CORP.LAB', correct: true },
          { text: 'alice@CORP.LAB: realm names are converted to upper case', misconception: 'Realm names are case-sensitive and are not converted. corp.lab and CORP.LAB are two realms.' },
          { text: 'The default realm, because the suffix is ignored', misconception: 'The default realm is only used when no @REALM is given.' },
        ],
        explanation: 'Type the realm in capitals (`kinit alice@CORP.LAB`), or leave it out (`kinit alice`) to use default_realm.',
      },
    ],
  },
  {
    id: 'kerberos-kinit-errors',
    title: 'Place a kinit failure on the right layer from its message and the KDC log',
    why: 'kinit is the first stage of every Kerberos login. Its error message, plus one line in the KDC log, tells you whether to work on configuration, DNS, the network, time or the account.',
    teach: `
Run \`kdestroy; kinit\` and read the message. Each one belongs to a layer:

1. **Cannot find KDC for realm**: the client has nowhere to send the request. krb5.conf has no kdc line for the realm and the SRV records are missing (or dns_lookup_kdc is false, or the realm name is wrong). Check \`host -t SRV _kerberos._udp.corp.lab\`.
2. **Cannot contact any KDC**: the client knows where the KDC is but gets no usable answer. **How long** it takes matters:
- **Slow** (several seconds): packets are dropped, usually by a firewall on the path or on the KDC host. The KDC log shows nothing from you.
- **Fast**: something answered with an error at once: nothing listens on port 88 (krb5-kdc stopped, ICMP port unreachable comes back) or a firewall rejects.
3. **Clock skew too great**: the client's clock is more than 300 s from the KDC's. Fix NTP.
4. **Password incorrect**: the KDC could not decrypt the pre-authentication timestamp with alice's key.
5. **Client '...' not found in Kerberos database**: no such principal.

Then confirm on the KDC with \`journalctl -u krb5-kdc\`. Each request gets one line with its type (AS_REQ, TGS_REQ), the client, the service and the result:
- **NEEDED_PREAUTH** followed by **ISSUE**: a normal kinit. The first request is always answered with "pre-authentication required".
- **PREAUTH_FAILED**: wrong password. **CLIENT_NOT_FOUND**: no such user.
- **No line at all**: the request never reached krb5kdc (DNS pointed elsewhere, routing, firewall).
`,
    example: {
      problem: 'On ws01, kinit fails at once:\n```\nalice@ws01:~$ kinit\nkinit: Cannot find KDC for realm "CORP.LAB" while getting initial credentials\nalice@ws01:~$ host -t SRV _kerberos._udp.corp.lab\nHost _kerberos._udp.corp.lab not found: 3(NXDOMAIN)\n```\nkrb5.conf on ws01 lists no kdc lines. What happened?',
      steps: [
        '"Cannot find KDC" is the configuration and DNS layer: the client has no address to send to.',
        'krb5.conf has no kdc lines, so the library relies on DNS SRV records.',
        'The SRV query returns NXDOMAIN: the record is missing from the corp.lab zone (for example, the zone was regenerated without its SRV records).',
        'Restore the `_kerberos._udp` and `_kerberos._tcp` records in the zone on ns1, bump the serial and reload; then kinit again.',
      ],
      answer: 'The Kerberos SRV records are missing from corp.lab, and krb5.conf lists no KDC. Restore the records (with a new serial) and kinit works again.',
    },
    drills: [
      {
        id: 'kerberos-kinit-errors-d1', kind: 'single', level: 'beginner', concepts: ['ad.kerberos'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/troubleshoot'],
        prompt: 'kinit prints `Client \'carol@CORP.LAB\' not found in Kerberos database while getting initial credentials`. What do you check?',
        options: [
          { text: 'Whether the principal carol exists on the KDC (kadmin.local -q "listprincs")', correct: true },
          { text: 'Carol\'s password', misconception: 'The KDC never got as far as checking a password: it has no principal by that name.' },
          { text: 'The SRV records', misconception: 'The KDC was found and answered. A missing record gives "Cannot find KDC".' },
          { text: 'The client\'s clock', misconception: 'Skew gives "Clock skew too great". This message is about the account.' },
        ],
        explanation: 'CLIENT_NOT_FOUND: the principal doesn\'t exist, or the name or realm is spelt differently. Create it with addprinc if it should exist.',
      },
      {
        id: 'kerberos-kinit-errors-d2', kind: 'single', level: 'beginner', concepts: ['ad.kerberos'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/troubleshoot'],
        prompt: 'Every kinit by alice produces two KDC log lines: first **NEEDED_PREAUTH**, then **ISSUE**. Is something wrong?',
        options: [
          { text: 'No: the first request is answered with "pre-authentication required", then the client proves the password and gets its TGT', correct: true },
          { text: 'Yes: her first attempt used a wrong password', misconception: 'A wrong password is PREAUTH_FAILED. NEEDED_PREAUTH is the KDC asking for proof, which happens on every kinit.' },
          { text: 'Yes: the KDC is overloaded and dropped the first request', misconception: 'The KDC answered the first request on purpose, with a request for pre-authentication.' },
        ],
        explanation: 'With +preauth the KDC never sends anything encrypted with the user\'s key until the client has encrypted a timestamp with it. That costs one extra round trip every time.',
      },
      {
        id: 'kerberos-kinit-errors-d3', kind: 'single', level: 'intermediate', concepts: ['ad.kerberos', 'fw.stateful'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/troubleshoot'],
        prompt: 'kinit fails **immediately** with "Cannot contact any KDC for realm \'CORP.LAB\'". The SRV records point at ns1, and the firewall on ns1 accepts port 88. What do you check on ns1 first?',
        options: [
          { text: 'Whether krb5-kdc is running and listening on port 88 (systemctl status krb5-kdc, ss -ulnp)', correct: true },
          { text: 'A firewall that drops port 88', misconception: 'A drop makes kinit wait before failing. An immediate failure means something answered with an error, such as port unreachable from a host where nothing listens.' },
          { text: 'alice\'s password', misconception: 'No KDC answered, so no password was checked.' },
        ],
        explanation: 'Fast failure: nothing listens on 88, so ns1 answers ICMP port unreachable. Start krb5-kdc and check `journalctl -u krb5-kdc` for why it stopped.',
      },
      {
        id: 'kerberos-kinit-errors-d4', kind: 'text', level: 'intermediate', concepts: ['ad.kerberos'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/operate'],
        prompt: 'In the MIT KDC log, which result word follows a request that was granted a ticket?',
        accept: ['ISSUE'], placeholder: 'result',
        explanation: 'ISSUE means the ticket was issued. Other results name the refusal: NEEDED_PREAUTH, PREAUTH_FAILED, CLIENT_NOT_FOUND.',
      },
      {
        id: 'kerberos-kinit-errors-d5', kind: 'single', level: 'advanced', concepts: ['ad.kerberos', 'ad.dns'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/troubleshoot'],
        prompt: 'kinit on ws01 waits and fails with "Cannot contact any KDC". `journalctl -u krb5-kdc` on ns1 shows no request from ws01, and `tcpdump -n -i eth0 port 88` on ns1 shows no packets from ws01 either. `host -t SRV _kerberos._udp.corp.lab` on ws01 answers `0 0 88 kdc-old.corp.lab.` Where is the fault?',
        options: [
          { text: 'In DNS: the SRV record points at a host that is not the KDC, so the requests go there', correct: true },
          { text: 'In ns1\'s firewall', misconception: 'Then tcpdump on ns1 would still see the packets arrive. Nothing arrives because nothing is sent to ns1.' },
          { text: 'In krb5-kdc on ns1', misconception: 'krb5-kdc never sees a request, and no packet reaches ns1: the client isn\'t talking to ns1 at all.' },
        ],
        explanation: 'Follow the request: the SRV record names kdc-old, so ws01 sends there and gets no answer. Point the record at ns1 (and bump the zone serial).',
      },
    ],
  },
  {
    id: 'kerberos-clock-and-lifetimes',
    title: 'Work out clock skew and ticket validity from date and klist output',
    why: '"Clock skew too great" and expired tickets are the most common Kerberos tickets in practice. Both are arithmetic on timestamps once you know the limits.',
    teach: `
**Clock skew.** Every authenticator carries the client's time, and the KDC and servers reject it if it is more than **clockskew** (300 seconds, 5 minutes) from their own clock, in either direction.
1. Read both clocks: \`date\` on the client and on the KDC (or the server), close together.
2. Convert the difference to seconds: minutes × 60 plus seconds.
3. More than 300: Kerberos fails, however correct the password. Exactly 300 or less: accepted.
4. Fix whichever clock is wrong with NTP (\`timedatectl set-ntp true\`), never by raising clockskew, which widens the window for replayed messages.

**Ticket validity.** \`klist\` shows the cache and its tickets:
\`\`\`
Ticket cache: FILE:/tmp/krb5cc_1000
Default principal: alice@CORP.LAB

Valid starting       Expires              Service principal
21/10/26 08:15:00    21/10/26 18:15:00    krbtgt/CORP.LAB@CORP.LAB
	renew until 22/10/26 08:15:00
\`\`\`
- **Default principal**: who you are.
- The **krbtgt/CORP.LAB** line is the TGT. Other lines are service tickets (host/srv01.corp.lab@CORP.LAB after an SSH login).
- **Expires minus Valid starting** is the lifetime: here 10 hours. The client asks for ticket_lifetime in krb5.conf; the KDC grants at most **max_life** from kdc.conf, so the smaller one wins.
- After Expires, the ticket is useless: run kinit again. Service tickets cannot outlive the TGT they came from.

A KDC that stops doesn't break tickets already issued: they keep working until they expire, because servers check tickets with their own keytab.
`,
    example: {
      problem: 'alice\'s kinit fails with "Clock skew too great". You run date on both machines within a second of each other:\n```\nalice@ws01:~$ date\nWed Oct 21 10:02:10 UTC 2026\nroot@ns1:~# date\nWed Oct 21 10:07:25 UTC 2026\n```',
      steps: [
        'Difference: 10:07:25 − 10:02:10 = 5 minutes 15 seconds.',
        'In seconds: 5 × 60 + 15 = 315.',
        '315 is more than the 300 s clockskew, so the KDC rejects ws01\'s timestamp.',
        'Which clock is wrong? Check `timedatectl` on both: the one with "System clock synchronized: no" (here ws01) is the one to fix, with `sudo timedatectl set-ntp true`.',
      ],
      answer: 'ws01 is 315 s behind the KDC, 15 s over the limit. Turn NTP back on for ws01; don\'t touch clockskew.',
    },
    drills: [
      {
        id: 'kerberos-clock-and-lifetimes-d1', kind: 'text', level: 'beginner', concepts: ['ad.kerberos', 'ntp.sync'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/internals'],
        prompt: 'The client shows **09:58:30** and the KDC **10:04:00**. How many seconds apart are they?',
        accept: ['330', '330 s', '330 seconds'], placeholder: 'seconds',
        explanation: '10:04:00 − 09:58:30 = 5 minutes 30 seconds = 330 s, which is over the 300 s limit.',
      },
      {
        id: 'kerberos-clock-and-lifetimes-d2', kind: 'single', level: 'beginner', concepts: ['ad.kerberos', 'ntp.sync'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/internals'],
        prompt: 'A server\'s clock is **4 minutes 50 seconds ahead** of the KDC. Does a Kerberos SSH login to it work?',
        options: [
          { text: 'Yes: 290 s is within the 300 s tolerance', correct: true },
          { text: 'No: a server ahead of the KDC always fails', misconception: 'The tolerance applies in both directions. Only the size of the difference matters.' },
          { text: 'No: any difference over 60 s fails', misconception: 'The default clockskew is 300 s.' },
        ],
        explanation: '4 × 60 + 50 = 290 s, which is under 300. It works, but it is close: fix NTP on that server before it drifts further.',
      },
      {
        id: 'kerberos-clock-and-lifetimes-d3', kind: 'text', level: 'intermediate', concepts: ['ad.kerberos'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/config'],
        prompt: 'klist shows the TGT line `21/10/26 08:15:00    21/10/26 18:15:00    krbtgt/CORP.LAB@CORP.LAB`. How many hours is the ticket valid?',
        accept: ['10', '10 h', '10 hours'], placeholder: 'hours',
        explanation: 'Expires minus Valid starting: 18:15 − 08:15 = 10 hours, the Debian KDC default max_life.',
      },
      {
        id: 'kerberos-clock-and-lifetimes-d4', kind: 'single', level: 'intermediate', concepts: ['ad.kerberos'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/config'],
        prompt: 'ws01\'s krb5.conf sets `ticket_lifetime = 24h`, and the KDC\'s kdc.conf sets `max_life = 10h 0m 0s` for the realm. How long is alice\'s TGT valid after kinit?',
        options: [
          { text: '10 hours: the KDC grants at most max_life', correct: true },
          { text: '24 hours: the client decides the lifetime', misconception: 'The client only asks. The KDC caps the request at max_life.' },
          { text: 'It fails: the request exceeds max_life', misconception: 'The KDC shortens the lifetime; it doesn\'t refuse the request.' },
        ],
        explanation: 'The smaller of the requested ticket_lifetime and the KDC\'s max_life wins.',
      },
      {
        id: 'kerberos-clock-and-lifetimes-d5', kind: 'single', level: 'advanced', concepts: ['ad.kerberos'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/internals'],
        prompt: 'ns1\'s KDC has been stopped for 20 minutes. alice got her TGT and a ticket for host/srv01.corp.lab two hours ago. What still works?',
        options: [
          { text: 'Her SSH login to srv01 with the ticket she already has; new service tickets and new kinits fail', correct: true },
          { text: 'Nothing: every Kerberos login needs the KDC', misconception: 'Servers decrypt tickets with their own keytab. A ticket already issued works without the KDC until it expires.' },
          { text: 'Everything, including tickets for new services', misconception: 'A ticket for a service she hasn\'t used yet needs a TGS exchange, which needs the KDC.' },
        ],
        explanation: 'The AP exchange doesn\'t involve the KDC. Existing tickets keep working; anything that needs a new ticket (kinit, a first visit to another service) waits for the KDC.',
      },
    ],
  },
  {
    id: 'kerberos-service-name',
    title: 'Predict which service principal a client requests for a host name',
    why: 'Kerberos fails with "Server not found" or falls back to passwords when the name you type doesn\'t become the principal that exists. Predicting the name tells you whether to fix DNS, the principal or the habit.',
    teach: `
When you run \`ssh NAME\`, the client needs a ticket for \`host/<canonical name>@<REALM>\`. It builds both parts like this:

1. **Canonicalise the name with forward DNS.** A short name gets the search domain (\`srv01\` → \`srv01.corp.lab\`). A CNAME is followed to its target (\`www.corp.lab\` → \`srv01.corp.lab\`). The result is the name in the principal.
2. **Reverse DNS only if rdns = true.** With \`rdns = false\` (the lab's setting) no PTR lookup is done, so an IP address stays an IP address: \`ssh 10.0.20.10\` asks for \`host/10.0.20.10\`, which doesn't exist. Kerberos fails and ssh tries the next method.
3. **Pick the realm** from \`[domain_realm]\` (\`.corp.lab = CORP.LAB\`), or else the default realm.
4. **Ask the KDC** for that principal. "Server not found in Kerberos database" means no principal has that exact name.

On the server, sshd accepts the ticket and then maps the client principal to a local account: \`alice@CORP.LAB\` → \`alice\` in the default realm, or whichever principals \`~/.k5login\` of the target account lists. That file is read by sshd on the server; the KDC never sees it.

To test a name without logging in: \`kvno host/NAME\` asks for the ticket and prints its key version, or the error.
`,
    example: {
      problem: '`www.corp.lab` is a CNAME for `srv01.corp.lab`. alice has a TGT and runs `ssh www.corp.lab`. srv01 only has the principal host/srv01.corp.lab. Does Kerberos work?',
      steps: [
        'Forward DNS: www.corp.lab is a CNAME, so the client follows it to srv01.corp.lab.',
        'The canonical name gives the principal host/srv01.corp.lab.',
        '[domain_realm] maps .corp.lab to CORP.LAB, so the full name is **host/srv01.corp.lab@CORP.LAB**.',
        'That principal exists and srv01\'s keytab holds its key, so the login uses gssapi-with-mic.',
      ],
      answer: 'Yes. The CNAME is followed, the client asks for host/srv01.corp.lab@CORP.LAB, and srv01 has that key.',
    },
    drills: [
      {
        id: 'kerberos-service-name-d1', kind: 'text', level: 'beginner', concepts: ['ad.kerberos', 'dns.resolution'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/internals'],
        prompt: 'ws01\'s search domain is corp.lab. `files` has an A record (no CNAME) in corp.lab. Which service principal does `ssh files` request?',
        accept: ['host/files.corp.lab@CORP.LAB', 'host/files.corp.lab'], placeholder: 'principal',
        explanation: 'The search domain completes the name to files.corp.lab, which is canonical already. Realm from [domain_realm]: host/files.corp.lab@CORP.LAB.',
      },
      {
        id: 'kerberos-service-name-d2', kind: 'text', level: 'intermediate', concepts: ['ad.kerberos', 'dns.resolution'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/internals'],
        prompt: '`git.corp.lab` is a CNAME for `dev02.corp.lab`. With rdns = false, which service principal does `ssh git.corp.lab` request?',
        accept: ['host/dev02.corp.lab@CORP.LAB', 'host/dev02.corp.lab'], placeholder: 'principal',
        explanation: 'Forward canonicalisation follows the CNAME, so the principal uses the target name dev02.corp.lab.',
      },
      {
        id: 'kerberos-service-name-d3', kind: 'single', level: 'intermediate', concepts: ['ad.kerberos', 'ssh.userauth'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/troubleshoot'],
        prompt: 'A colleague always runs `ssh 10.0.20.10` and complains that srv01 asks for a password while others log in with Kerberos. rdns = false. What is the right fix?',
        options: [
          { text: 'Connect by name (ssh srv01.corp.lab) so the client asks for host/srv01.corp.lab', correct: true },
          { text: 'Set GSSAPIAuthentication yes on srv01', misconception: 'It is already on: Kerberos works for colleagues who use the name. The problem is the principal requested for an IP address.' },
          { text: 'Run ktadd host/srv01.corp.lab again on srv01', misconception: 'The keytab is fine. The client asks for host/10.0.20.10, which has no principal, so no ticket is issued.' },
          { text: 'Raise clockskew', misconception: 'Time has nothing to do with it; the principal name is wrong.' },
        ],
        explanation: 'With rdns = false an IP address is not turned into a name, so the request is for host/10.0.20.10. Use the name (or, if IPs are really needed, rdns with correct PTR records, or an extra principal).',
      },
      {
        id: 'kerberos-service-name-d4', kind: 'single', level: 'advanced', concepts: ['ad.kerberos', 'ssh.userauth'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/config'],
        prompt: 'On srv01, `/home/deploy/.k5login` contains the line `alice@CORP.LAB`. alice has a TGT on ws01. What does that file allow?',
        options: [
          { text: 'alice can log in to srv01 as the account deploy with her Kerberos ticket', correct: true },
          { text: 'deploy can log in to ws01 as alice', misconception: '.k5login lists principals allowed into the account that owns the file, on the server where it is.' },
          { text: 'The KDC issues alice a ticket for the principal deploy@CORP.LAB', misconception: 'The KDC never reads .k5login. sshd on srv01 reads it after accepting alice\'s ticket for host/srv01.corp.lab.' },
        ],
        explanation: 'sshd maps the authenticated principal to the target account. Without .k5login only the principal of the same name (deploy@CORP.LAB) may log in as deploy. Once the file exists, it lists exactly which principals may, so deploy@CORP.LAB would need its own line too.',
      },
      {
        id: 'kerberos-service-name-d5', kind: 'text', level: 'advanced', concepts: ['ad.kerberos'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/operate'],
        prompt: 'Without logging in, you want to check that the KDC can issue a ticket for srv01\'s SSH service and see its key version. Type the command on ws01.',
        accept: ['kvno host/srv01.corp.lab', 'kvno host/srv01.corp.lab@CORP.LAB'], placeholder: 'command',
        explanation: '`kvno host/srv01.corp.lab` runs the TGS exchange and prints `host/srv01.corp.lab@CORP.LAB: kvno = N`, or "Server not found" if the principal is missing.',
      },
    ],
  },
  {
    id: 'kerberos-keytab-kvno',
    title: 'Compare a server\'s keytab with the KDC\'s key version and repair it safely',
    why: 'kinit and kvno can both work while logins to one server fail. The usual cause is a keytab whose key version no longer matches the KDC, often after a well-meant key change on the wrong machine.',
    teach: `
Every principal has a key and a **key version number (kvno)** that goes up by one each time the key changes (\`cpw\`, \`ktadd\`). The KDC always encrypts service tickets with the **current** key, and the ticket carries its kvno. The server decrypts it with the matching entry in \`/etc/krb5.keytab\`; if it has no entry with that kvno, the login fails.

1. **The KDC's view**: on a client, \`kvno host/srv01.corp.lab\` → \`host/srv01.corp.lab@CORP.LAB: kvno = 3\`.
2. **The server's view**: on srv01, \`sudo klist -ke\` lists every key it holds, with its kvno and encryption type.
3. **Compare.** The keytab must contain the KDC's current kvno. Only older ones → the key was changed on the KDC without updating this server.

**The repair** is \`ktadd\`, run **on the server that uses the keytab**: \`sudo kadmin -p alice/admin -q "ktadd host/srv01.corp.lab"\`. ktadd creates a new random key (kvno + 1) on the KDC and writes it into the **local** keytab in the same step, so they can't diverge. (Name your admin principal: with sudo, kadmin would default to root/admin.)

Two ways to cause the fault: running ktadd on another machine (the new key lands in **that** machine's keytab), or \`cpw -randkey\` on the KDC (new key on the KDC only). Both raise the kvno and leave the server behind.

After any key change, clients may still hold service tickets with the old kvno. They keep working only while the old entry stays in the keytab; otherwise \`kdestroy\` and \`kinit\` on the client fetch a ticket with the new one.
`,
    example: {
      problem: 'Kerberos SSH logins to web02 fail, while kinit works:\n```\nalice@ws01:~$ kvno host/web02.corp.lab\nhost/web02.corp.lab@CORP.LAB: kvno = 5\n\nroot@web02:~# klist -k\nKeytab name: FILE:/etc/krb5.keytab\nKVNO Principal\n---- --------------------------------------------\n   4 host/web02.corp.lab@CORP.LAB\n   4 host/web02.corp.lab@CORP.LAB\n```',
      steps: [
        'The KDC encrypts tickets for web02 with kvno 5.',
        'web02\'s keytab only has kvno 4 (two entries: one per encryption type). It can\'t decrypt a kvno 5 ticket.',
        'Someone changed the key without updating web02, for example ktadd run on another host.',
        'On web02: `sudo kadmin -p alice/admin -q "ktadd host/web02.corp.lab"`. The key becomes kvno 6 on the KDC and in web02\'s keytab.',
        'On ws01: `kdestroy; kinit`, then `kvno host/web02.corp.lab` shows 6, and `ssh -o PreferredAuthentications=gssapi-with-mic web02.corp.lab` logs in, which proves Kerberos works because no other method is allowed.',
      ],
      answer: 'web02\'s keytab is one version behind (4 vs 5). Run ktadd on web02 itself, which moves both sides to kvno 6, then get fresh tickets on the client.',
    },
    drills: [
      {
        id: 'kerberos-keytab-kvno-d1', kind: 'text', level: 'beginner', concepts: ['ad.kerberos'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/internals'],
        prompt: '`kvno host/srv01.corp.lab` shows kvno = 3. You then run ktadd for host/srv01.corp.lab on srv01. After kdestroy and kinit on the client, what does `kvno host/srv01.corp.lab` show?',
        accept: ['4', 'kvno = 4'], placeholder: 'number',
        explanation: 'ktadd generates a new key, so the kvno goes up by one: 3 → 4, on the KDC and in srv01\'s keytab.',
      },
      {
        id: 'kerberos-keytab-kvno-d2', kind: 'text', level: 'beginner', concepts: ['ad.kerberos'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/operate'],
        prompt: 'Type the command, run on srv01, that lists the keys in its default keytab with their kvno and encryption types.',
        accept: ['sudo klist -ke', /^(?=.*\s-[a-z]*k)(?=.*\s-[a-z]*e)(sudo\s+)?klist(\s+-[ket]+)+(\s+(file:)?\/etc\/krb5\.keytab)?$/i],
        placeholder: 'command',
        explanation: '`klist -k` reads the keytab (root only, mode 600) and `-e` adds the encryption types.',
      },
      {
        id: 'kerberos-keytab-kvno-d3', kind: 'single', level: 'intermediate', concepts: ['ad.kerberos', 'ssh.userauth'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/troubleshoot'],
        prompt: '`kvno host/srv01.corp.lab` shows **kvno = 7** and srv01\'s `klist -ke` shows entries with **kvno 7**. Kerberos SSH logins to srv01 still fail. Where do you look next?',
        options: [
          { text: 'At sshd and the account: GSSAPIAuthentication in sshd -T, .k5login mapping, and srv01\'s clock', correct: true },
          { text: 'Run ktadd again on srv01', misconception: 'The key versions already match. A new key changes nothing about the real fault.' },
          { text: 'At the SRV records', misconception: 'kvno worked, so the client found the KDC and got a service ticket.' },
        ],
        explanation: 'Matching kvno rules out the keytab. What remains is on the server: whether sshd offers GSSAPI, whether the principal maps to the account, and whether srv01\'s clock is within 300 s.',
      },
      {
        id: 'kerberos-keytab-kvno-d4', kind: 'single', level: 'intermediate', concepts: ['ad.kerberos'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/operate'],
        prompt: 'An admin runs `kadmin.local -q "cpw -randkey host/srv01.corp.lab"` on ns1 "to rotate the key". What happens?',
        options: [
          { text: 'The KDC gets a new key with a higher kvno, srv01\'s keytab doesn\'t, and new Kerberos logins to srv01 fail', correct: true },
          { text: 'The KDC and srv01 both get the new key', misconception: 'cpw changes the key on the KDC only. Nothing is written to srv01\'s keytab.' },
          { text: 'Nothing changes until srv01 reboots', misconception: 'New service tickets use the new key straight away. srv01 can\'t decrypt them.' },
        ],
        explanation: 'Rotate with ktadd on srv01, which changes the key and writes it locally in one step.',
      },
      {
        id: 'kerberos-keytab-kvno-d5', kind: 'order', level: 'advanced', concepts: ['ad.kerberos', 'ssh.userauth'], learn: ['lesson/kerberos/skills', 'lesson/kerberos/operate'],
        prompt: 'Put the steps of a safe key rotation for srv01 in order.',
        items: ['On srv01: sudo kadmin -p alice/admin -q "ktadd host/srv01.corp.lab"', 'On srv01: sudo klist -ke shows the new kvno', 'On ws01, once srv01\'s keytab is confirmed: kdestroy, then kinit', 'On ws01: kvno host/srv01.corp.lab shows the same kvno', 'On ws01: ssh -o PreferredAuthentications=gssapi-with-mic srv01.corp.lab hostname'],
        explanation: 'Change the key where it is used, confirm the keytab, get fresh tickets, compare versions, then prove it with a login that may only use Kerberos (gssapi-with-mic), so it cannot fall back to keys or passwords.',
      },
    ],
  },
];
