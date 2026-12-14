import type { Lesson } from '../types';
import { KERBEROS_GUIDE } from './guide';

export const KERBEROS_LESSON: Lesson = {
  id: 'kerberos',
  moduleId: 'C',
  title: 'Kerberos and DNS service records',
  level: 'intermediate',
  summary: `How Kerberos single sign-on works on Linux with MIT krb5. We cover realms and principals, how the KDC is found through DNS SRV records, the AS and TGS exchanges, pre-authentication, tickets and keytabs, clock skew, and Kerberos logins over SSH (GSSAPI). The same protocol is the core of Active Directory logons, so what you learn here carries over.`,
  concepts: ['ad.kerberos', 'ad.dns', 'dns.zone', 'ssh.userauth'],
  mode: 'simulated',

  what: `
**Kerberos** lets you prove who you are to network services without sending your password to each of them. It does that through a trusted third party, the **KDC** (Key Distribution Center). You prove your password to the KDC **once** and get a **ticket-granting ticket (TGT)**. After that, for each service you want to use, you get a **service ticket** without authenticating again. That is **single sign-on**: your password never crosses the network, and the servers you use never see it.

Where is it used? In every **Active Directory** logon and file share access, in FreeIPA/IdM in Linux estates, in SSH logins with GSSAPI, in web single sign-on (SPNEGO), in NFSv4 with sec=krb5, and in databases and Hadoop.

### Names
Kerberos has its own vocabulary, and the rest of the lesson relies on these five terms:
- **Realm**: the administrative domain. By convention it's the DNS domain in capitals: \`CORP.LAB\`. (In AD the realm is the AD domain.)
- **Principal**: an identity in the realm. Users look like \`alice@CORP.LAB\`, and admins like \`alice/admin@CORP.LAB\`. Services have principals too: \`host/srv01.corp.lab@CORP.LAB\` (SSH and general host services), \`HTTP/www.corp.lab\`, \`nfs/...\`. AD calls service principal names **SPNs**.
- **KDC**: the server that holds every principal's long-term key. In MIT Kerberos it's \`krb5kdc\` (Authentication Service + Ticket-Granting Service) and \`kadmind\` (administration). In AD every domain controller is a KDC.
- **Keytab**: a file with a service's long-term keys (\`/etc/krb5.keytab\`). Think of it as the service's password.
- **Credential cache**: where your tickets live (\`/tmp/krb5cc_UID\`). \`klist\` shows you what's in it.

:::practice
Q: Which principal would a web service on intranet.example.org in the realm EXAMPLE.ORG use?
A: \`HTTP/intranet.example.org@EXAMPLE.ORG\`.
Q: What is a keytab, and why does it have to be protected like a password?
A: It's a file holding a service's **long-term keys**. Anyone who reads it can impersonate that service.
:::

### Finding the KDC
A client has to know where the KDC is before it can ask for anything. It has two ways to find out: either the KDCs are listed in \`/etc/krb5.conf\`, or the client looks them up in **DNS SRV records**: \`_kerberos._udp.corp.lab\` → "priority 0, weight 0, port 88, host ns1.corp.lab".
- The name pattern is \`_service._protocol.domain\`, where the domain is the realm in lower case: realm CORP.LAB → \`_kerberos._udp.corp.lab\` and \`_kerberos._tcp.corp.lab\`; \`_kerberos-adm._tcp\` finds the admin server.
- Realm names are case-sensitive, so \`alice@corp.lab\` is a different (and usually non-existent) realm from \`alice@CORP.LAB\`.
- Active Directory clients find their domain controllers the same way (\`_ldap._tcp.dc._msdcs.DOMAIN\`, \`_kerberos._tcp.DOMAIN\`). That's why **broken DNS = broken logons**.

:::practice
Q: krb5.conf for the realm EXAMPLE.ORG lists no KDC. Which DNS names does the library look up?
A: \`_kerberos._udp.example.org\` and \`_kerberos._tcp.example.org\` (the realm in lower case).
Q: A DNS change removed the Kerberos SRV records. What does kinit report on clients that don't list a KDC in krb5.conf?
A: "**Cannot find KDC** for realm …": the client doesn't know where to send its request.
:::

### Why it is a troubleshooting topic
Kerberos rarely breaks by itself. It depends on four things, and they usually belong to other teams:
- **DNS**, to find the KDC and to build service names ([DNS](#/lesson/transport/what)).
- **Time**: tickets carry timestamps, and 5 minutes of skew is fatal ([time synchronisation](#/lesson/ntp/what)).
- **The network**: UDP/TCP 88 to the KDC.
- **Keys**, which must match on the KDC and in each server's keytab.

:::practice
Q: Name the four things outside the KDC that Kerberos depends on.
A: **DNS** (finding the KDC, naming services), **time** (5-minute tolerance), **the network** (port 88 to the KDC) and **keys** that match in each server's keytab.
Q: Which team would you contact first when kinit fails with "Clock skew too great"?
A: Whoever runs **time synchronisation** (NTP) for that machine: the fix is the time source, not Kerberos.
:::

### In the lab
- corp.lab is the realm **CORP.LAB**. ns1 runs the MIT KDC and kadmind, and the corp.lab zone has the SRV records.
- Every corp.lab machine has \`/etc/krb5.conf\` (with no KDC listed, so DNS is used) and systemd-timesyncd.
- srv01 has a keytab for \`host/srv01.corp.lab\`.
- alice's Kerberos password is \`Corp-Lab-2026\`, and the admin principal \`alice/admin\` has \`Corp-Admin-2026\`.

> Simulated: krb5.conf and kdc.conf parsing, SRV-based KDC location, AS exchange with encrypted-timestamp pre-authentication, TGS exchange, ticket lifetimes (max_life), 300 s clock skew, kadmind ACLs, keytabs with key version numbers, \`kinit\`/\`klist\`/\`kvno\`/\`kdestroy\`/\`kadmin\`/\`kadmin.local\`, per-host clocks (\`date\`, \`timedatectl\`) and sshd \`GSSAPIAuthentication\` with \`.k5login\`; requests are UDP/TCP packets through the lab network, so DNS, routing and firewalls affect them. Not simulated: real cryptography, cross-realm trust, ticket renewal, forwarding/delegation, NTP packets, Windows clients.
`,

  internals: `
### The three exchanges
Here's the whole conversation when alice on ws01 logs in to srv01. Read it top to bottom: the numbers 1, 2 and 3 mark the three exchanges we'll go through below.
\`\`\`
alice (ws01)                     KDC (ns1)                       srv01
  | 1 AS-REQ  alice → krbtgt         |                               |
  |---------------------------------->|                               |
  | KRB-ERROR: PREAUTH_REQUIRED       |                               |
  |<----------------------------------|                               |
  | AS-REQ + {timestamp}K_alice       |                               |
  |---------------------------------->|  checks key and clock         |
  | AS-REP: TGT {..}K_krbtgt          |                               |
  |         + session key {..}K_alice |                               |
  |<----------------------------------|                               |
  | 2 TGS-REQ: TGT + authenticator    |                               |
  |---------------------------------->|                               |
  | TGS-REP: ticket {..}K_host/srv01  |                               |
  |<----------------------------------|                               |
  | 3 AP-REQ: ticket + authenticator (inside SSH: gssapi-with-mic)    |
  |------------------------------------------------------------------>|
  |                                    srv01 decrypts with its keytab |
\`\`\`
1. **AS exchange** (Authentication Service, \`kinit\`): the client asks for a TGT. With pre-authentication (the default, \`+preauth\`) the KDC first answers *KDC_ERR_PREAUTH_REQUIRED*. The client then sends its current time **encrypted with the key derived from the password**. If the KDC can decrypt it with its own copy of the key, the password was right, and the timestamp must also be within 5 minutes of the KDC's clock. The reply contains the TGT (encrypted with the **krbtgt** key, which only the KDC knows) and a session key encrypted for the client. Why the extra round trip? Part of the reply is encrypted with the user's key. Without pre-authentication, **anyone** could ask the KDC for a reply for any user and then try passwords against it on their own computer, as fast as they like, without the KDC ever noticing (this attack is called *AS-REP roasting*). Pre-authentication makes the client prove it knows the password **before** the KDC sends anything encrypted with that key.
2. **TGS exchange** (Ticket-Granting Service, \`kvno\`, or automatically when you use a service): the client presents the TGT plus an **authenticator** (a timestamp encrypted with the session key), and it names the service it wants. The KDC returns a **service ticket** encrypted with the **service's** long-term key, and the ticket carries the key version number (**kvno**).
3. **AP exchange** (the application): the client hands the service ticket to the server. The server decrypts it **with the key in its keytab**, and if the keytab lacks that kvno, it can't. Notice that no KDC is involved in this step: servers never talk to the KDC to verify a user.

:::practice
Q: alice already has a TGT. She opens an NFS share with Kerberos for the first time. Which exchange happens with the KDC, and does she type her password again?
A: A **TGS exchange**: the client presents its TGT and gets a service ticket for nfs/<server>. No password is needed, because the TGT proves who she is.
Q: During the AP exchange, does the file server contact the KDC to check alice's ticket?
A: **No.** The server decrypts the ticket with the key in its own keytab. That's why a wrong keytab breaks logins even when the KDC is healthy.
:::

### Why time matters
Many protocols stop replays with a challenge. Kerberos uses timestamps instead. Every authenticator carries the client's time, and KDCs and servers reject anything more than **clockskew** (300 s) away from their own clock. On top of that, they remember the authenticators they have seen recently. The consequence is that a client 6 minutes off can type the right password and still fail ("Clock skew too great").

:::practice
Q: One client is 4 minutes ahead of the KDC, and another is 7 minutes behind. Which one fails with "Clock skew too great"?
A: Only the one **7 minutes** behind: the limit is 300 seconds (5 minutes) in either direction.
Q: Why does Kerberos depend on time at all, when many protocols use a challenge?
A: Authenticators carry a **timestamp** so that servers can reject replayed old messages without an extra round trip. That only works if the clocks agree.
:::

### How names become principals
When you type \`ssh srv01.corp.lab\`, the client needs a ticket for \`host/<name>@<REALM>\`. So it has to work out both parts, and then the server has to map the result to an account:
- **Name**: the host name, canonicalised through DNS (CNAMEs are followed: \`www.corp.lab\` → \`srv01.corp.lab\`). With \`rdns = false\` no reverse lookup is done, so if you connect to an **IP address** the client asks for \`host/10.0.20.10\`, which does not exist.
- **Realm**: taken from \`[domain_realm]\` (\`.corp.lab = CORP.LAB\`), or else the default realm.
- On the server, sshd maps the client principal to a local account: \`alice@CORP.LAB\` → \`alice\` in the default realm, or whatever \`~/.k5login\` lists.

:::practice
Q: \`ftp.corp.lab\` is a CNAME for \`files01.corp.lab\`. With rdns = false, which service principal does a Kerberos client request for \`ssh ftp.corp.lab\`?
A: \`host/files01.corp.lab@CORP.LAB\`: the name is canonicalised through DNS by following the CNAME.
Q: Why does \`ssh 10.0.20.10\` fall back to a password prompt while \`ssh srv01.corp.lab\` logs in with Kerberos (rdns = false)?
A: The client asks for \`host/10.0.20.10\`, which doesn't exist, so Kerberos fails and another method is tried. Use the host name (or add rdns and correct PTR records).
:::

### Keys and key version numbers
Every principal has a key, and a **kvno** that goes up each time the key changes (\`cpw\`, \`ktadd\`). The KDC always encrypts with the current key, so the keytab must have that kvno.

This is where a common mistake comes from. **ktadd** in kadmin randomises the key and writes it to the local keytab in one step, so you run it **on the server that uses the keytab**. If you run ktadd somewhere else, or run \`cpw -randkey\` on the KDC, you silently break the server until its keytab is replaced.

One more detail: clients may hold service tickets for the old kvno until they expire. That's why keeping old keytab entries for a while is common practice.

:::practice
Q: An admin ran \`ktadd host/web02.corp.lab\` on the KDC instead of on web02. What breaks, and why?
A: Kerberos logins to **web02**: ktadd gave the principal a new key (higher kvno) and wrote it to the KDC's keytab, not web02's. The KDC now encrypts tickets with a key that web02 doesn't have.
Q: How do you compare the kvno the KDC uses with the one in a server's keytab?
A: On a client: \`kvno host/SERVER\` (the KDC's current kvno). On the server: \`klist -k\` (the kvnos in the keytab). They must match.
:::

`,

  deployment: [
    {
      id: 'mit-client',
      platform: 'Debian/Ubuntu: Kerberos client',
      summary: 'Join a Linux machine to an existing realm as a client and log in with tickets. Steps marked "simulated" work in the sandbox (ws01 is already configured).',
      prerequisites: ['The realm name and DNS SRV records for the KDC (or the KDC host names).', 'Working DNS and NTP.'],
      steps: [
        { title: 'Install the client tools', command: 'sudo apt install krb5-user', what: 'kinit, klist, kvno, kdestroy, kadmin and /etc/krb5.conf.', why: 'The installer asks for the default realm; RHEL: dnf install krb5-workstation.', expected: '' },
        { title: 'Check how the KDC will be found', command: 'host -t SRV _kerberos._udp.corp.lab\nhost -t SRV _kerberos._tcp.corp.lab', what: 'The SRV records the library uses when krb5.conf lists no KDC.', why: 'Without them (and without kdc lines) every kinit fails with "Cannot find KDC".', expected: '_kerberos._udp.corp.lab has SRV record 0 0 88 ns1.corp.lab.', simulated: true },
        { title: 'Configure the realm', command: 'sudoedit /etc/krb5.conf\n\n[libdefaults]\n\tdefault_realm = CORP.LAB\n\tdns_lookup_kdc = true\n\trdns = false\n\n[domain_realm]\n\t.corp.lab = CORP.LAB', what: 'Default realm, KDC discovery through DNS, host-to-realm mapping.', why: 'rdns = false avoids depending on reverse DNS (PTR records) to build service names.', expected: '', simulated: true },
        { title: 'Keep the clock right', command: 'timedatectl\nsudo timedatectl set-ntp true', what: 'NTP must be active.', why: 'More than 5 minutes of skew and every Kerberos request fails.', expected: 'System clock synchronized: yes', simulated: true },
        { title: 'Get and inspect a ticket', command: 'kinit alice\nklist\nkvno host/srv01.corp.lab', what: 'TGT, then a service ticket.', why: 'Proves the AS and TGS exchanges; kvno shows the service key version.', expected: 'host/srv01.corp.lab@CORP.LAB: kvno = 2', simulated: true },
      ],
    },
    {
      id: 'mit-ssh-sso',
      platform: 'Debian: Kerberos logins for sshd',
      summary: 'Give a server a host principal and keytab, and enable GSSAPI in sshd.',
      prerequisites: ['An admin principal allowed by kadm5.acl (alice/admin in the lab).', 'The server is a Kerberos client (krb5.conf, NTP).'],
      steps: [
        { title: 'Create the host principal (once, if missing)', command: 'kadmin -p alice/admin -q "addprinc -randkey host/srv01.corp.lab"', what: 'Registers the service with a random key.', why: 'Service principals have no password; their key lives only in the keytab.', expected: 'Principal "host/srv01.corp.lab@CORP.LAB" created.', simulated: true },
        { title: 'Write the key into the server\'s keytab, on the server', command: 'sudo kadmin -p alice/admin -q "ktadd host/srv01.corp.lab"\nsudo klist -ke', what: 'Creates a new key (kvno + 1) and stores it in /etc/krb5.keytab.', why: 'Running it on the server keeps the KDC and the keytab in step. Note "sudo kadmin" would default to root/admin: name your admin principal.', expected: '   3 host/srv01.corp.lab@CORP.LAB (aes256-cts-hmac-sha1-96)', simulated: true },
        { title: 'Enable GSSAPI in sshd', command: 'echo "GSSAPIAuthentication yes" | sudo tee /etc/ssh/sshd_config.d/20-kerberos.conf\nsudo sshd -t && sudo systemctl reload ssh\nsudo sshd -T | grep gssapi', what: 'sshd now offers gssapi-keyex and gssapi-with-mic.', why: 'Debian\'s sshd default is no; the client side (ssh_config) already says yes.', expected: 'gssapiauthentication yes', simulated: true },
        { title: 'Test from a client', command: 'kinit\nssh -v -o PubkeyAuthentication=no -o PasswordAuthentication=no srv01.corp.lab hostname', what: 'Forces Kerberos as the only method.', why: 'Otherwise a fallback to keys or passwords hides a broken Kerberos setup.', expected: 'debug1: Authenticated to srv01.corp.lab ([10.0.20.10]:22) using "gssapi-with-mic".', simulated: true },
      ],
    },
    {
      id: 'mit-kdc',
      platform: 'Debian: MIT KDC (overview)',
      summary: 'What setting up a KDC involves (ns1 in the lab is already a KDC).',
      prerequisites: ['A dedicated, well-protected host; working DNS and NTP.'],
      steps: [
        { title: 'Install and create the realm', command: 'sudo apt install krb5-kdc krb5-admin-server\nsudo krb5_newrealm', what: 'Creates the database (/var/lib/krb5kdc/principal) and the stash file with the master key.', why: 'The database holds every key of the realm: whoever reads it can impersonate anyone.', expected: '' },
        { title: 'Check the KDC configuration and ACL', command: 'cat /etc/krb5kdc/kdc.conf\ncat /etc/krb5kdc/kadm5.acl', what: 'Ports, lifetimes, database path; who may administer.', why: '"*/admin@CORP.LAB *" gives every /admin principal full rights.', expected: '*/admin@CORP.LAB    *', simulated: true },
        { title: 'Create users and admins', command: 'sudo kadmin.local -q "addprinc alice"\nsudo kadmin.local -q "addprinc alice/admin"', what: 'kadmin.local works directly on the database as root.', why: 'Keep admin principals separate from everyday user principals.', expected: 'Principal "alice@CORP.LAB" created.', simulated: true },
        { title: 'Publish the KDC in DNS and open the firewall', command: '_kerberos._udp      IN SRV 0 0 88  kdc1\n_kerberos._tcp      IN SRV 0 0 88  kdc1\n_kerberos-adm._tcp  IN SRV 0 0 749 kdc1\n\nnft: udp dport { 88, 464 } accept; tcp dport { 88, 464, 749 } accept', what: 'Clients find the KDC; the ports are reachable.', why: 'Port 88 for tickets, 464 for password changes, 749 for kadmin.', expected: '', simulated: true },
      ],
    },
    {
      id: 'ad-kerberos-linux',
      platform: 'Active Directory with Linux clients',
      summary: 'The same protocol with AD as the KDC.',
      prerequisites: ['An AD domain; DNS on the Linux host pointing to the domain controllers.'],
      steps: [
        { title: 'Discover and join', command: 'realm discover corp.example.com\nsudo realm join -U Administrator corp.example.com', what: 'realmd finds the domain through SRV records, creates a computer account and a keytab, and configures sssd.', why: 'Creates host/ and RestrictedKrbHost/ SPNs for the machine automatically.', expected: 'corp.example.com\n  type: kerberos\n  realm-name: CORP.EXAMPLE.COM' },
        { title: 'Check from Windows', command: 'klist\nsetspn -L SRV01\nw32tm /query /status', what: 'Windows tickets, the SPNs of a computer account, time sync.', why: 'The same failure classes: SPN missing or duplicated, time skew, DNS SRV.', expected: '' },
      ],
    },
  ],

  configIntro: `
Kerberos configuration is small, but every line matters. It comes in three parts. The client file decides how the KDC is found and how names map to realms. The KDC files decide ticket lifetimes and who may administer. And the keytab is the service's secret.
`,

  configFiles: [
    {
      platform: 'Linux client (MIT krb5)',
      items: [
        { path: '/etc/krb5.conf', purpose: 'Default realm, KDC location (kdc lines or DNS SRV), lifetimes, domain → realm mapping.' },
        { path: '/tmp/krb5cc_UID', purpose: 'Your credential cache (tickets). Some systems use KEYRING: or KCM: caches.' },
        { path: '~/.k5login', purpose: 'Principals allowed to log in as this account (instead of the default name mapping).' },
        { path: '/etc/krb5.keytab', purpose: 'Long-term keys of the host\'s service principals (servers only). root 600.' },
        { path: '/etc/ssh/sshd_config(.d/*.conf): GSSAPIAuthentication', purpose: 'Kerberos logins for sshd.' },
      ],
    },
    {
      platform: 'MIT KDC (Debian)',
      items: [
        { path: '/etc/krb5kdc/kdc.conf', purpose: 'Realms served, ports, database, max_life/max_renewable_life.' },
        { path: '/etc/krb5kdc/kadm5.acl', purpose: 'kadmind permissions (read at start).' },
        { path: '/var/lib/krb5kdc/principal', purpose: 'The principal database (binary; use kadmin).' },
        { path: '/etc/krb5kdc/stash', purpose: 'Master key stash, lets the KDC start unattended.' },
        { path: 'DNS zone: _kerberos._udp / _kerberos._tcp / _kerberos-adm._tcp SRV', purpose: 'How clients find the KDC and kadmind.' },
      ],
    },
  ],

  directives: [
    { name: 'default_realm (krb5.conf)', compiledDefault: 'none', recommended: 'Your realm (CORP.LAB)', explanation: 'Realm appended to names without @REALM.', security: 'A wrong default realm sends credentials to the wrong KDC (or none).' },
    { name: 'dns_lookup_kdc', compiledDefault: 'true', recommended: 'true with SRV records (or explicit kdc lines)', explanation: 'Find KDCs through _kerberos._udp/_tcp SRV records when the realm has no kdc entries.', security: 'DNS answers are not authenticated, but a fake KDC cannot produce valid tickets without the keys; mutual authentication still protects the user.' },
    { name: 'rdns', compiledDefault: 'true', recommended: 'false', explanation: 'Use reverse DNS (PTR) to canonicalise server names. false avoids failures from missing or wrong PTR records.', security: 'Reverse DNS is easy to spoof; forward canonicalisation is safer.' },
    { name: 'ticket_lifetime / max_life', compiledDefault: '1 day / 1 day', recommended: '10 h (Debian KDC default) / workday', explanation: 'The client asks for ticket_lifetime; the KDC grants at most max_life.', security: 'Shorter lifetimes limit the use of a stolen ticket cache.' },
    { name: 'clockskew', compiledDefault: '300 (s)', recommended: '300', explanation: 'Allowed time difference.', security: 'Raising it widens the replay window. Fix NTP instead.' },
    { name: 'default_principal_flags = +preauth (kdc.conf)', compiledDefault: 'no preauth', recommended: '+preauth', explanation: 'Require encrypted-timestamp pre-authentication for new principals.', security: 'Without it anyone can request an AS-REP for a user and try passwords offline ("AS-REP roasting").' },
    { name: 'GSSAPIAuthentication (sshd)', compiledDefault: 'no', recommended: 'yes on Kerberos-joined servers', explanation: 'Accept Kerberos tickets for SSH logins (gssapi-with-mic).', security: 'Authentication strength = the user\'s Kerberos password; no keys on disk to steal.' },
  ],

  troubleshootingIntro: `
### Read the error, then follow the chain
Kerberos error messages are precise once you know what each one means. A login with Kerberos goes through three stages: getting a TGT (kinit), getting a ticket for the service (kvno), and the service accepting it. Your first job is to find which stage fails, and you can test each one separately.

1. **Does kinit fail?** Then the message tells you where:
- *Cannot find KDC*: the client doesn't know where the KDC is (krb5.conf, or the DNS SRV records).
- *Cannot contact any KDC*: the KDC was found but it doesn't answer (network, firewall, or the KDC is down). A slow failure means packets are dropped; a fast one means nothing listens.
- *Clock skew too great*: the client's clock is more than 5 minutes off the KDC's.
- *Password incorrect* or *not found in Kerberos database*: the account or the password.
2. **kinit works, but the service does not?** Run \`kvno host/NAME\`. *Server not found* means the service's principal is missing, or the name is wrong: Kerberos needs the full name (FQDN), not a CNAME alias or an IP address, and it needs the right realm.
3. **kvno works, but the login does not?** Then the problem is on the server: the keytab is missing or holds an older key version (compare \`klist -ke\` with \`kvno\`), the service isn't configured for Kerberos (GSSAPIAuthentication), the user mapping is wrong (\`.k5login\`), or the server's clock is off.
4. **Always check the KDC's log.** \`journalctl -u krb5-kdc\` shows every request and its result.
5. **Prove the fix with a login that cannot fall back** to another method: \`ssh -o PubkeyAuthentication=no -o PasswordAuthentication=no\`.

:::practice
Q: kinit fails at once with "Cannot contact any KDC". Is that more likely a firewall drop or a KDC that isn't running?
A: A **fast** failure means something answered with an error: either nothing listens on port 88 (the KDC is down) or a firewall **rejects** the request. A firewall that drops would make kinit wait before failing. Check \`systemctl status krb5-kdc\` and the KDC host's ruleset.
Q: kinit works, but \`kvno host/fs02.example.org\` says "Server not found in Kerberos database". What do you check?
A: Whether the **principal exists** with exactly that name (use the FQDN, not an alias or IP) in the right realm: \`kadmin.local -q "getprinc host/fs02.example.org"\`.
:::

### Where to look
There are three places to look, and each one shows a different side of the same login:
- Client: \`kinit\`, \`klist\`, \`kvno host/NAME\`, \`ssh -v\`, \`date\` or \`timedatectl\`, \`host -t SRV _kerberos._udp.DOMAIN\`.
- KDC: \`journalctl -u krb5-kdc\` (one line per request: AS_REQ or TGS_REQ, the client, the service and the result: ISSUE, NEEDED_PREAUTH, PREAUTH_FAILED, CLIENT_NOT_FOUND, LOOKING_UP_SERVER ...), and \`kadmin.local -q "getprinc NAME"\`.
- Server: \`klist -ke\` (the keytab), \`sshd -T | grep gssapi\`, the sshd log (GSSAPI errors only appear at LogLevel DEBUG1).

:::practice
Q: Where can you see, for each request, whether the KDC issued a ticket or why it refused?
A: In the KDC's log: \`journalctl -u krb5-kdc\` (with results such as ISSUE, PREAUTH_FAILED, CLIENT_NOT_FOUND).
Q: Which command shows you the key versions stored in a server's keytab?
A: \`klist -ke\` on the server.
:::

`,

  errorMap: [
    { message: 'kinit: Cannot find KDC for realm "CORP.LAB" while getting initial credentials', layer: 'Configuration / DNS', meaning: 'No kdc line and no SRV records: nothing to ask.', firstCheck: 'host -t SRV _kerberos._udp.corp.lab; /etc/krb5.conf [realms]' },
    { message: "kinit: Cannot contact any KDC for realm 'CORP.LAB' while getting initial credentials", layer: 'Network / KDC', meaning: 'KDCs known but no answer: firewall (slow) or KDC down (fast).', firstCheck: 'ss -ulnp on the KDC; tcpdump port 88; nft list ruleset' },
    { message: 'kinit: Clock skew too great while getting initial credentials', layer: 'Time', meaning: 'Client and KDC clocks differ by more than 5 minutes.', firstCheck: 'date on both; timedatectl' },
    { message: 'kinit: Password incorrect while getting initial credentials', layer: 'Account', meaning: 'Pre-authentication failed (KDC log: PREAUTH_FAILED).', firstCheck: 'journalctl -u krb5-kdc; getprinc (failed attempts)' },
    { message: "kinit: Client 'bob@CORP.LAB' not found in Kerberos database while getting initial credentials", layer: 'Account', meaning: 'No such principal.', firstCheck: 'kadmin.local -q "listprincs"' },
    { message: 'kvno: Server not found in Kerberos database while getting credentials for host/www.corp.lab@CORP.LAB', layer: 'Service principal', meaning: 'Principal missing or the name differs from what was registered.', firstCheck: 'host -t CNAME the name; listprincs host/*' },
    { message: 'Permission denied (publickey,gssapi-keyex,gssapi-with-mic).', layer: 'Server', meaning: 'GSSAPI was offered but the server rejected the ticket (or the client had none).', firstCheck: 'klist on the client; kvno vs klist -ke on the server' },
    { message: 'Key version number for principal in key table is incorrect (sshd, LogLevel DEBUG1)', layer: 'Keytab', meaning: 'The server\'s keytab is behind the KDC.', firstCheck: 'kvno host/NAME vs sudo klist -ke' },
  ],

  scenarioIds: ['krb-clock-skew', 'krb-missing-srv', 'krb-kdc-firewall', 'krb-stale-keytab'],
  assessmentId: 'kerberos',
  references: [
    { title: 'RFC 4120: The Kerberos Network Authentication Service (V5)', url: 'https://www.rfc-editor.org/rfc/rfc4120' },
    { title: 'RFC 2782: A DNS RR for specifying the location of services (DNS SRV)', url: 'https://www.rfc-editor.org/rfc/rfc2782' },
    { title: 'RFC 4462: GSS-API authentication for SSH', url: 'https://www.rfc-editor.org/rfc/rfc4462' },
    { title: 'MIT Kerberos documentation: krb5.conf, kdc.conf, kadmin', url: 'https://web.mit.edu/kerberos/krb5-latest/doc/admin/index.html' },
    { title: 'Debian Wiki: Kerberos', url: 'https://wiki.debian.org/Kerberos' },
    { title: 'Microsoft Learn: Kerberos authentication overview', url: 'https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview' },
  ],
  guide: KERBEROS_GUIDE,
  caseStudyIds: ['domain-login'],
};
