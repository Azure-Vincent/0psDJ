import type { Skill } from '../types';

// Core skills of the Active Directory, DNS and Kerberos lesson. Lab: domain corp.lab (NetBIOS
// CORP, realm CORP.LAB), DCs dc01 10.0.20.5 (FSMO roles, PDC emulator) and dc02 10.0.20.6,
// Windows 11 clients such as WS07, file server fs01. Windows Server 2022 output.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'ad-kerberos-dc-locator-dns',
    title: 'Check that a domain member can find its domain controllers through DNS',
    why: 'Every logon, Group Policy refresh and file share access starts with DNS finding a DC. When that link breaks, everything after it fails with misleading messages.',
    teach: `
Clients don't keep a list of DCs. They ask DNS for **SRV records** that each DC's Netlogon service registers. So two things must be true: the client asks the right servers, and those servers hold the records.

1. **The client uses only AD DNS servers.** \`Get-DnsClientServerAddress -AddressFamily IPv4\` must list DCs (10.0.20.5, 10.0.20.6) and nothing else. A router or public resolver as "secondary" is not redundancy: it answers NXDOMAIN for corp.lab, the client caches that, and failures come and go. Internet names belong on the DCs as **forwarders**.
2. **The records exist.** The DC locator asks, in this order:
- \`_ldap._tcp.<Site>._sites.dc._msdcs.corp.lab\`: DCs in the client's site.
- \`_ldap._tcp.dc._msdcs.corp.lab\`: every DC (port 389).
Other records you'll use: \`_kerberos._tcp.corp.lab\` (KDCs, port 88), \`_ldap._tcp.gc._msdcs.corp.lab\` (Global Catalog, port 3268), and \`<DSA-GUID>._msdcs.corp.lab\`, a CNAME replication partners use to find each other.
3. **Each DC registered all of its records.** One SRV answer per DC. A DC missing from the answer didn't register: on that DC, compare \`%SystemRoot%\\System32\\config\\netlogon.dns\` (what it should register) with DNS, run \`dcdiag /test:dns\`, then \`nltest /dsregdns\` to register again.

DCs need care too. Each DC's own DNS client should list **another DC first**, its own IP second and \`127.0.0.1\` last. A DC that only asks itself can wait at boot for its own DNS, which waits for AD (DNS Server event 4013).
`,
    example: {
      problem: 'There are two DCs, but a client using the right DNS servers gets only one answer:\n```\nPS C:\\> Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.corp.lab\nName                           Type TTL Section NameTarget    Priority Weight Port\n_ldap._tcp.dc._msdcs.corp.lab  SRV  600 Answer  dc01.corp.lab 0        100    389\n```\nWhat is wrong, and where do you work on it?',
      steps: [
        'The query went to AD DNS and succeeded, so the client side is fine: the problem is the content of the zone.',
        'dc02 is missing from the generic SRV record, so dc02\'s Netlogon did not register (or its records were removed).',
        'On dc02: `dcdiag /test:dns /v` explains why registration fails (for example dc02\'s DNS client points at a non-AD resolver, or the zone does not allow secure dynamic updates).',
        'Fix that cause, then `nltest /dsregdns` on dc02 registers every record listed in its netlogon.dns.',
        'Run the query again: you should see one SRV answer for each DC.',
      ],
      answer: 'dc02 failed to register its SRV records. Find the reason with dcdiag /test:dns on dc02, fix it, and re-register with nltest /dsregdns.',
    },
    drills: [
      {
        id: 'ad-kerberos-dc-locator-dns-d1', kind: 'text', level: 'beginner', concepts: ['ad.dns'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/internals'],
        prompt: 'A client of corp.lab sits in the AD site **Paris**. Which SRV record name does the DC locator query first?',
        accept: ['_ldap._tcp.Paris._sites.dc._msdcs.corp.lab', '_ldap._tcp.Paris._sites.dc._msdcs.corp.lab.'], placeholder: 'record name',
        explanation: 'The site-specific record is `_ldap._tcp.<Site>._sites.dc._msdcs.<domain>`. If it returns nothing, the locator falls back to `_ldap._tcp.dc._msdcs.corp.lab`.',
      },
      {
        id: 'ad-kerberos-dc-locator-dns-d2', kind: 'text', level: 'beginner', concepts: ['ad.dns'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/internals'],
        prompt: 'Which SRV record name lists the **Global Catalog** servers of the corp.lab forest?',
        accept: ['_ldap._tcp.gc._msdcs.corp.lab', '_ldap._tcp.gc._msdcs.corp.lab.'], placeholder: 'record name',
        explanation: 'Global Catalog servers register `_ldap._tcp.gc._msdcs.corp.lab`, pointing at port 3268.',
      },
      {
        id: 'ad-kerberos-dc-locator-dns-d3', kind: 'single', level: 'intermediate', concepts: ['ad.dns', 'dns.resolution'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/config'],
        prompt: 'The DHCP scope for the office hands out the DNS servers **10.0.20.5, 10.0.20.6, 1.1.1.1** "so the Internet keeps working if both DCs are down". What should you change?',
        options: [
          { text: 'Remove 1.1.1.1 from the scope and give the DCs DNS forwarders for Internet names', correct: true },
          { text: 'Nothing: the third server is only used when both DCs are unreachable', misconception: 'Clients also turn to other servers when the first is slow. 1.1.1.1 then answers NXDOMAIN for corp.lab, which is cached and breaks logons and Group Policy intermittently.' },
          { text: 'Put 1.1.1.1 first, so Internet lookups are faster', misconception: 'Then most lookups for corp.lab go to a resolver that has never heard of it, and DC location fails most of the time.' },
          { text: 'Add hosts file entries for dc01 and dc02 on every client', misconception: 'The locator needs SRV records, which a hosts file cannot provide.' },
        ],
        explanation: 'Domain members must use only AD DNS servers. The DCs forward unknown names to the Internet, so clients still resolve everything.',
      },
      {
        id: 'ad-kerberos-dc-locator-dns-d4', kind: 'order', level: 'intermediate', concepts: ['ad.dns'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/deploy'],
        prompt: 'Put the DNS servers in the order they should be configured on **dc02** (10.0.20.6), from preferred to last.',
        items: ['10.0.20.5 (dc01)', '10.0.20.6 (its own IP)', '127.0.0.1'],
        explanation: 'Another DC first, so dc02 can resolve its partners and register its records even while its own DNS is still loading; its own IP second; loopback last.',
      },
      {
        id: 'ad-kerberos-dc-locator-dns-d5', kind: 'text', level: 'advanced', concepts: ['ad.dns', 'win.services'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/operate'],
        prompt: 'You fixed the DNS client settings on dc02. Type the command, run on dc02, that makes Netlogon register all of its DC records now, without restarting any service.',
        accept: ['nltest /dsregdns', /^nltest(\.exe)?\s+\/dsregdns$/i], placeholder: 'command',
        explanation: '`nltest /dsregdns` registers every record in netlogon.dns immediately. It is safer than restarting Netlogon, which briefly stops locator and NTLM answers from that DC.',
      },
    ],
  },
  {
    id: 'ad-kerberos-read-nltest',
    title: 'Read nltest output to tell a DC location fault from a broken secure channel',
    why: 'Users see "domain isn\'t available" and "trust relationship failed" as the same problem: they can\'t log on. nltest separates "can\'t find a DC" from "found one, but the computer\'s own account doesn\'t work".',
    teach: `
Two nltest commands test two different links.

**1. \`nltest /dsgetdc:corp.lab /force\`** runs the DC locator now (\`/force\` ignores the cache): DNS SRV query, CLDAP ping, pick the first DC that answers. A healthy result names the DC, its address and its **flags**:
- **PDC**: this DC holds the PDC emulator role.
- **GC**: it is a Global Catalog server.
- **KDC**: it issues Kerberos tickets. **TIMESERV**: it serves time.
- **WRITABLE**: not a read-only DC.
- **CLOSE_SITE**: it is in the client's own site. Missing means the client is using a DC elsewhere.

A failure looks like \`Getting DC name failed: Status = 1355 0x54b ERROR_NO_SUCH_DOMAIN\`. That is a **location** fault: wrong DNS servers, missing SRV records, or no DC answering. Go back to DNS.

**2. \`nltest /sc_verify:corp.lab\`** tests the **secure channel**: the computer account password that the computer and AD both hold. Healthy output shows \`Trusted DC Connection Status Status = 0 0x0 NERR_Success\` and \`Trust Verification Status = 0 0x0 NERR_Success\`. A non-zero status (for example \`1787 0x6fb ERROR_NO_TRUST_SAM_ACCOUNT\`, when the computer object was deleted or reset) means the computer can't prove who it is. Users then see "The trust relationship between this workstation and the primary domain failed". \`Test-ComputerSecureChannel\` gives the same verdict as True or False.

Why the two copies diverge: the computer changes its password every 30 days, so a VM restored from an older snapshot holds an outdated one. The repair, from a local administrator logon, resets it on both sides without leaving the domain: \`Test-ComputerSecureChannel -Repair -Credential CORP\\adm-alice\`. Rejoin only if the computer object is gone.
`,
    example: {
      problem: 'WS12 was rolled back to a snapshot from two months ago. Logged on as the local administrator you run:\n```\nC:\\> nltest /dsgetdc:corp.lab /force\n           DC: \\\\dc01.corp.lab\n      Address: \\\\10.0.20.5\n        Flags: PDC GC DS LDAP KDC TIMESERV GTIMESERV WRITABLE DNS_DC DNS_DOMAIN DNS_FOREST CLOSE_SITE FULL_SECRET WS DS_8 DS_9 DS_10 KEYLIST\nThe command completed successfully\nPS C:\\> Test-ComputerSecureChannel\nFalse\n```',
      steps: [
        '`/dsgetdc` succeeded: DNS and the locator work, and dc01 (a KDC, in the client\'s site) answered. Location is not the problem.',
        '`Test-ComputerSecureChannel` returns False: the secure channel is broken.',
        'The snapshot explains it: WS12 has changed its machine password since the snapshot was taken, so its restored copy no longer matches AD.',
        'Repair from this local admin session: `Test-ComputerSecureChannel -Repair -Credential CORP\\adm-alice`, then check it returns True and log on with a domain account.',
      ],
      answer: 'DC location works; the secure channel is broken by the snapshot rollback. Repair it with Test-ComputerSecureChannel -Repair, no rejoin needed.',
    },
    drills: [
      {
        id: 'ad-kerberos-read-nltest-d1', kind: 'text', level: 'beginner', concepts: ['ad.dns'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/troubleshoot'],
        prompt: 'In the Flags line of `nltest /dsgetdc` output, which flag shows that the chosen DC holds the PDC emulator role?',
        accept: ['PDC'], placeholder: 'flag',
        explanation: 'PDC marks the PDC emulator, which is also the root of the domain time hierarchy and the preferred target for password changes.',
      },
      {
        id: 'ad-kerberos-read-nltest-d2', kind: 'single', level: 'beginner', concepts: ['ad.dns'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/troubleshoot'],
        prompt: '`nltest /dsgetdc:corp.lab /force` prints `Getting DC name failed: Status = 1355 0x54b ERROR_NO_SUCH_DOMAIN`. What do you check first?',
        options: [
          { text: 'The client\'s DNS servers and whether they return the corp.lab SRV records', correct: true },
          { text: 'The computer\'s secure channel with nltest /sc_verify', misconception: 'The secure channel needs a DC to talk to. The client hasn\'t even found one yet.' },
          { text: 'The clock on the client', misconception: 'Time matters for Kerberos, after a DC is found. 1355 means the locator found no DC at all.' },
          { text: 'The user\'s group memberships', misconception: 'Groups matter for authorisation, long after DC location.' },
        ],
        explanation: '1355 is a location failure: wrong DNS servers, missing SRV records or no DC answering the CLDAP ping. Start with `Get-DnsClientServerAddress` and `Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.corp.lab`.',
      },
      {
        id: 'ad-kerberos-read-nltest-d3', kind: 'single', level: 'intermediate', concepts: ['ad.dns'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/internals'],
        prompt: 'On a PC in the branch office, `nltest /dsgetdc:corp.lab /force` succeeds but the Flags line has no **CLOSE_SITE**. What does that tell you?',
        options: [
          { text: 'The DC it found is not in the PC\'s own site, so the PC authenticates against a DC elsewhere', correct: true },
          { text: 'The DC is not a KDC', misconception: 'That would be shown by a missing KDC flag. CLOSE_SITE is about the site.' },
          { text: 'DC location failed', misconception: 'Location succeeded: a DC was returned. The flag describes where that DC is.' },
        ],
        explanation: 'CLOSE_SITE means the DC is in the client\'s site. Without it, check whether the branch has a working DC and whether its subnet is mapped to the right site.',
      },
      {
        id: 'ad-kerberos-read-nltest-d4', kind: 'single', level: 'intermediate', concepts: ['ad.kerberos'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/troubleshoot'],
        prompt: 'On WS21, `/dsgetdc` finds dc01, but `nltest /sc_verify:corp.lab` reports a trust verification status of `1787 0x6fb ERROR_NO_TRUST_SAM_ACCOUNT`. Which explanation fits?',
        options: [
          { text: 'The computer account in AD was deleted or reset, so WS21 can\'t authenticate as itself', correct: true },
          { text: 'The DNS servers are wrong', misconception: 'DNS worked: /dsgetdc found dc01. The failure is in the computer account.' },
          { text: 'The user\'s password expired', misconception: 'sc_verify tests the computer\'s own account, not a user\'s.' },
        ],
        explanation: 'Check the computer object on a DC (`Get-ADComputer WS21 -Properties PasswordLastSet`). If it exists, repair the channel; if it was deleted, rejoin.',
      },
      {
        id: 'ad-kerberos-read-nltest-d5', kind: 'text', level: 'advanced', concepts: ['ad.kerberos', 'ops.recovery'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/operate'],
        prompt: 'Logged on to a broken workstation as the local administrator, type the Windows PowerShell command that repairs its secure channel without leaving the domain, using the account CORP\\adm-alice.',
        accept: ['Test-ComputerSecureChannel -Repair -Credential CORP\\adm-alice', /^test-computersecurechannel\s+(-repair\s+-credential\s+\S+|-credential\s+\S+\s+-repair)(\s+-verbose)?$/i, /^reset-computermachinepassword(\s+-server\s+\S+)?\s+-credential\s+\S+(\s+-server\s+\S+)?$/i],
        placeholder: 'command',
        explanation: '`Test-ComputerSecureChannel -Repair -Credential CORP\\adm-alice` resets the machine password on a DC and locally, keeping the computer object, its groups and its SID.',
      },
    ],
  },
  {
    id: 'ad-kerberos-time',
    title: 'Diagnose a Kerberos time failure and restore the domain time hierarchy',
    why: 'A clock more than 5 minutes off makes correct passwords fail. You need to recognise the symptom, measure the offset and fix the source, not the tolerance.',
    teach: `
Kerberos messages carry timestamps, and the default "Maximum tolerance for computer clock synchronization" is **5 minutes** (300 seconds). So time is part of authentication.

**The hierarchy** that keeps clocks together:
- Members (\`Type NT5DS\`) sync from a DC of their domain.
- DCs sync from the **PDC emulator**.
- The PDC emulator of the forest root syncs from a reliable external source (\`Type NTP\` with manual peers). It should be the only one that does.

**The diagnosis**, in three steps:
1. \`w32tm /query /source\` shows where this machine gets its time. A member should show a DC. \`Local CMOS Clock\` or \`Free-running System Clock\` means it has left the hierarchy.
2. \`w32tm /stripchart /computer:dc01.corp.lab /samples:3 /dataonly\` measures the offset against the DC in seconds. Compare its size (ignore the sign) with 300.
3. On the DC, failed pre-authentication is Security **4771**, and its failure code tells skew from password: **0x25** is clock skew, **0x18** is a bad password.

**The fix** for one member: \`w32tm /config /syncfromflags:domhier /update\`, then \`w32tm /resync\`. Check that the hypervisor's own guest time sync isn't fighting W32Time. For the PDC emulator: give it external peers (\`w32tm /config /manualpeerlist:"0.pool.ntp.org,0x8 1.pool.ntp.org,0x8" /syncfromflags:manual /reliable:yes /update\`).

Tell two pictures apart. One client off: only that client fails. The PDC emulator free-running: the whole domain drifts **together**, so logons keep working (no skew between members and DCs), while systems on real NTP (Linux hosts, appliances) drift away from it.

Never raise the tolerance to make the error go away: it widens the replay window for captured authenticators and leaves the clock wrong.
`,
    example: {
      problem: 'Only one virtual desktop fails domain logons. On it:\n```\nC:\\> w32tm /query /source\nFree-running System Clock\nC:\\> w32tm /stripchart /computer:dc01.corp.lab /samples:2 /dataonly\nTracking dc01.corp.lab [10.0.20.5:123].\nCollecting 2 samples.\n09:14:02, +412.3381021s\n09:14:04, +412.3379874s\n```',
      steps: [
        'The source is "Free-running System Clock": the desktop is not syncing from any DC.',
        'The offset is about 412 seconds, which is 6 minutes 52 seconds.',
        '412 is more than 300, so Kerberos rejects its requests: the DC logs 4771 with failure code 0x25 for its logons.',
        'Only this machine is affected, so the domain hierarchy itself is fine. Put the desktop back on it: `w32tm /config /syncfromflags:domhier /update`, then `w32tm /resync`.',
        'Verify: `w32tm /query /source` now shows a DC, and the stripchart offset is well under a second.',
      ],
      answer: 'The desktop is 412 s off (more than the 300 s tolerance) because it left the domain hierarchy. Reconfigure it with /syncfromflags:domhier and resync.',
    },
    drills: [
      {
        id: 'ad-kerberos-time-d1', kind: 'single', level: 'beginner', concepts: ['ad.kerberos', 'ntp.sync'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/internals'],
        prompt: 'A member\'s stripchart against dc01 shows an offset of **+185.2s**. Will Kerberos accept its requests?',
        options: [
          { text: 'Yes: 185 s is within the 300 s tolerance, but the drift should still be fixed before it grows', correct: true },
          { text: 'No: any offset over 60 s breaks Kerberos', misconception: 'The default tolerance is 5 minutes (300 seconds).' },
          { text: 'No: a positive offset is always rejected', misconception: 'The sign only says which clock is ahead. The size is compared with 300 s in either direction.' },
        ],
        explanation: '185 s is about 3 minutes, inside the 5-minute window. Logons still work, but a machine that is drifting will cross the limit if it isn\'t syncing.',
      },
      {
        id: 'ad-kerberos-time-d2', kind: 'text', level: 'beginner', concepts: ['ad.kerberos'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/internals'],
        prompt: 'Security event 4771 on a DC shows pre-authentication failed. Which failure code means the user typed a **bad password** (as opposed to clock skew)?',
        accept: ['0x18', '18'], placeholder: '0x..',
        explanation: '0x18 is a bad password; 0x25 is clock skew. Both are pre-authentication failures in the AS exchange.',
      },
      {
        id: 'ad-kerberos-time-d3', kind: 'text', level: 'intermediate', concepts: ['ntp.sync', 'ad.kerberos'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/troubleshoot'],
        prompt: 'A member shows `Local CMOS Clock` as its time source. Type the w32tm command that configures it to follow the domain hierarchy again (before you run w32tm /resync).',
        accept: ['w32tm /config /syncfromflags:domhier /update', /^w32tm(\.exe)?\s+\/config\s+(\/syncfromflags:domhier\s+\/update|\/update\s+\/syncfromflags:domhier)$/i],
        placeholder: 'command',
        explanation: '`/syncfromflags:domhier` selects the domain hierarchy and `/update` tells the service to apply the new configuration. Then `w32tm /resync` syncs now.',
      },
      {
        id: 'ad-kerberos-time-d4', kind: 'single', level: 'intermediate', concepts: ['ntp.sync', 'ad.kerberos'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/internals'],
        prompt: 'On dc01, which holds the PDC emulator role, `w32tm /query /source` shows `Local CMOS Clock`. Domain logons work. What is going on?',
        options: [
          { text: 'The whole domain follows dc01\'s unsynchronised clock and drifts together; logons work, but systems on real NTP drift away from it', correct: true },
          { text: 'Nothing: Local CMOS Clock is the correct source for the PDC emulator', misconception: 'The PDC emulator is the root of domain time and should sync from reliable external peers. Left at defaults it free-runs.' },
          { text: 'Every member will fail Kerberos within minutes', misconception: 'Members and DCs all follow dc01, so they stay together and see no skew between them.' },
        ],
        explanation: 'Configure external peers on the PDC emulator with `w32tm /config /manualpeerlist:... /syncfromflags:manual /reliable:yes /update`.',
      },
      {
        id: 'ad-kerberos-time-d5', kind: 'multi', level: 'advanced', concepts: ['ntp.sync'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/operate'],
        prompt: 'Which `w32tm /query /source` results are correct for the machine named? (dc01 holds the PDC emulator role.) Select all that apply.',
        options: [
          { text: 'WS07 (member): dc02.corp.lab', correct: true },
          { text: 'dc02 (DC): dc01.corp.lab', correct: true },
          { text: 'dc01 (PDC emulator): 0.pool.ntp.org,0x8', correct: true },
          { text: 'WS08 (member): time.windows.com', misconception: 'A member should follow the domain hierarchy (NT5DS) and sync from a DC, not from an Internet server.' },
          { text: 'dc01 (PDC emulator): Local CMOS Clock', misconception: 'Then the PDC emulator free-runs and the whole domain drifts with it.' },
        ],
        explanation: 'Members → any DC of their domain; DCs → the PDC emulator; the PDC emulator → external NTP peers.',
      },
    ],
  },
  {
    id: 'ad-kerberos-spn',
    title: 'Work out the SPN a service needs and fix missing or misplaced SPNs',
    why: 'A wrong SPN shows up as password prompts, "only works by IP" or KRB_AP_ERR_MODIFIED. You need to know which name the client asks for and which account must own it.',
    teach: `
In the TGS exchange the client names the service by its **SPN** (Service Principal Name), \`service/host[:port]\`. The KDC finds the **one** account whose \`servicePrincipalName\` attribute contains it, and encrypts the service ticket with **that account's** key. The service must then decrypt it with its own key.

So for any service, answer three questions:
1. **Which SPN does the client ask for?** The service class plus the name the client uses: \`HTTP/portal.corp.lab\` for a website, \`MSSQLSvc/sql01.corp.lab:1433\` for SQL Server, \`cifs/fs01.corp.lab\` for a share (covered by the computer's \`HOST/\` SPN), \`TERMSRV/app01.corp.lab\` for RDP.
2. **Which account runs the service?** A service running as the computer (SYSTEM, NETWORK SERVICE) uses the computer account, which registers its own HOST/ SPNs. A service running as a domain user such as \`CORP\\svc-portal\` needs its SPNs on **that** account.
3. **Is the SPN on exactly that account, and on no other?**

The errors map onto these questions:
- **KDC_ERR_S_PRINCIPAL_UNKNOWN** (0x7): no account has the SPN. The client falls back to NTLM, which may be blocked.
- **KRB_AP_ERR_MODIFIED** (System event 4 on the client): a ticket was issued, but the service can't decrypt it. The SPN is on the wrong account, or on two accounts (duplicate).

The tool is \`setspn\`: \`-Q SPN\` finds who owns it, \`-L account\` lists an account's SPNs, \`-X\` finds duplicates, \`-S SPN account\` adds one after checking for duplicates, \`-D SPN account\` removes one. After a fix, \`klist purge\` on the client drops the cached tickets, and \`klist get SPN\` proves the KDC now issues one.
`,
    example: {
      problem: 'The portal at https://portal.corp.lab runs as **CORP\\svc-portal**. Users get password prompts. On a client, `klist get HTTP/portal.corp.lab` fails with KDC_ERR_S_PRINCIPAL_UNKNOWN, and on a DC:\n```\nC:\\> setspn -Q HTTP/portal.corp.lab\nChecking domain DC=corp,DC=lab\n\nNo such SPN found.\n```\nWhat is wrong, and what is the fix?',
      steps: [
        'The client asks for `HTTP/portal.corp.lab`, the name in the URL.',
        '`setspn -Q` confirms no account owns that SPN, so the KDC can\'t issue a ticket and the browser falls back to NTLM or prompts.',
        'The portal runs as CORP\\svc-portal, so the SPN belongs on that account: `setspn -S HTTP/portal.corp.lab CORP\\svc-portal` (-S refuses to create a duplicate).',
        'On the client, `klist purge` then `klist get HTTP/portal.corp.lab`: a ticket now comes back from the KDC.',
      ],
      answer: 'The SPN HTTP/portal.corp.lab did not exist. Register it on the account the portal runs as (CORP\\svc-portal) with setspn -S, then purge and retest on the client.',
    },
    drills: [
      {
        id: 'ad-kerberos-spn-d1', kind: 'text', level: 'beginner', concepts: ['ad.kerberos'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/internals'],
        prompt: 'SQL Server listens on TCP 1433 on sql01.corp.lab. Type the SPN that clients request for it.',
        accept: ['MSSQLSvc/sql01.corp.lab:1433'], placeholder: 'service/host:port',
        explanation: 'SQL Server SPNs have the form MSSQLSvc/<FQDN>:<port>.',
      },
      {
        id: 'ad-kerberos-spn-d2', kind: 'single', level: 'beginner', concepts: ['ad.kerberos'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/troubleshoot'],
        prompt: '`klist get HTTP/wiki.corp.lab` fails, and the KDC\'s answer is **KDC_ERR_S_PRINCIPAL_UNKNOWN**. What does that mean?',
        options: [
          { text: 'No account in the domain has the SPN HTTP/wiki.corp.lab', correct: true },
          { text: 'Two accounts have the SPN', misconception: 'A duplicate lets the KDC issue a ticket that the service may not be able to decrypt (KRB_AP_ERR_MODIFIED).' },
          { text: 'The user\'s password is wrong', misconception: 'The user already has a TGT; the TGS exchange failed on the service name.' },
          { text: 'The clocks differ by more than 5 minutes', misconception: 'That is KRB_AP_ERR_SKEW.' },
        ],
        explanation: 'The KDC searched for the SPN and found no owner. Register it on the account the wiki runs as.',
      },
      {
        id: 'ad-kerberos-spn-d3', kind: 'text', level: 'intermediate', concepts: ['ad.kerberos'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/operate'],
        prompt: 'The wiki at http://wiki.corp.lab runs as **CORP\\svc-wiki**. Type the setspn command that adds its SPN to that account, refusing to create a duplicate.',
        accept: ['setspn -S HTTP/wiki.corp.lab CORP\\svc-wiki', /^setspn(\.exe)?\s+-s\s+http\/wiki\.corp\.lab\s+(corp\\)?svc-wiki$/i],
        placeholder: 'command',
        explanation: '`setspn -S` checks the forest for the SPN before adding it and refuses if another account already holds it, so it cannot create a duplicate.',
      },
      {
        id: 'ad-kerberos-spn-d4', kind: 'text', level: 'intermediate', concepts: ['ad.kerberos'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/operate'],
        prompt: 'Type the setspn command that searches the domain for SPNs registered on more than one account.',
        accept: ['setspn -X', /^setspn(\.exe)?\s+-x(\s+-f)?$/i], placeholder: 'command',
        explanation: '`setspn -X` reports each duplicate SPN with the accounts that hold it, ending with "found N group of duplicate SPNs".',
      },
      {
        id: 'ad-kerberos-spn-d5', kind: 'single', level: 'advanced', concepts: ['ad.kerberos'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/troubleshoot'],
        prompt: 'A service on APP01 was moved from running as the computer to running as **CORP\\svc-intranet**. Its SPN HTTP/intranet.corp.lab is still only on the APP01 computer account. What happens when a user connects with Kerberos?',
        options: [
          { text: 'The KDC encrypts the ticket with APP01\'s key, svc-intranet can\'t decrypt it, and the client logs KRB_AP_ERR_MODIFIED', correct: true },
          { text: 'The KDC refuses to issue a ticket: KDC_ERR_S_PRINCIPAL_UNKNOWN', misconception: 'The SPN exists (on APP01), so the KDC issues a ticket. It is encrypted for the wrong account.' },
          { text: 'It works, because the service still runs on APP01', misconception: 'The ticket is decrypted by the account the service runs as, not by the machine it runs on.' },
        ],
        explanation: 'Move the SPN: `setspn -D HTTP/intranet.corp.lab APP01`, then `setspn -S HTTP/intranet.corp.lab CORP\\svc-intranet`, then `klist purge` on clients.',
      },
    ],
  },
  {
    id: 'ad-kerberos-replication',
    title: 'Read repadmin output to find why domain controllers disagree',
    why: 'With two or more DCs, a user created on one may not exist on another. repadmin tells you whether replication fails and the error code names the cause.',
    teach: `
Every DC holds a writable copy of the directory. Changes are numbered with **USNs** and partners **pull** what they haven't seen over RPC: within a site within about 15 seconds of a change, between sites on the site-link schedule (180 minutes by default). **SYSVOL** (GPO files) is replicated separately, by **DFSR**.

Read the health in this order:
1. \`repadmin /replsummary\`: one line per DC, as source and as destination. **largest delta** is the time since the last successful replication; **fails/total** counts failing links; the last column holds the error. \`0 / 5\` with a delta of minutes is healthy.
2. \`repadmin /showrepl <DC>\`: each partner and partition with its last attempt and error, so you know **which** link fails.
3. Read the **error code**:
- **1722** "The RPC server is unavailable": the partner is down, or RPC (135 plus the dynamic range 49152–65535) is blocked between them.
- **1256** "The remote system is not available": a network-level failure to reach the partner.
- **8524** "...because of a DNS lookup failure": the destination couldn't resolve the partner's \`<DSA-GUID>._msdcs\` CNAME. Check its DNS client settings and the partner's registration.
- **8614** "...exceeded the tombstone lifetime": the DC hasn't replicated for longer than the **tombstone lifetime** (180 days). Deleted objects could come back as lingering objects, so **do not force it**: demote and rebuild that DC.
4. Fix the cause, then \`repadmin /syncall /AdeP\` to replicate now and verify.

Separately, if AD replicates but clients get different policy depending on the DC, look at DFSR on each DC (events 2213 after a dirty shutdown, 4012 offline too long): its SYSVOL is stale.
`,
    example: {
      problem: 'A user created on dc01 an hour ago cannot log on at a PC that uses dc02. On dc02:\n```\nC:\\> repadmin /replsummary\nSource DSA          largest delta    fails/total %%   error\n DC01                      01h:05m    5 /   5  100  (1722) The RPC server is unavailable.\n\nDestination DSA     largest delta    fails/total %%   error\n DC02                      01h:05m    5 /   5  100  (1722) The RPC server is unavailable.\n```',
      steps: [
        'Every link from DC01 to DC02 fails (5 / 5), and the last success was 1 hour 5 minutes ago: that is when the new user stopped reaching dc02.',
        'Error **1722**: dc02 can\'t reach the RPC server on dc01. DNS worked (otherwise it would be 8524).',
        'Check whether dc01 is up, then the path: `Test-NetConnection dc01.corp.lab -Port 135` from dc02, and whether a firewall change blocks 135 or the dynamic RPC range between the DCs.',
        'Once the path is fixed: `repadmin /syncall /AdeP`, then `repadmin /replsummary` shows 0 fails, and the user exists on dc02.',
      ],
      answer: 'Replication from dc01 to dc02 fails with 1722 (RPC unreachable). Fix the path or dc01, then force a sync and confirm 0 fails.',
    },
    drills: [
      {
        id: 'ad-kerberos-replication-d1', kind: 'text', level: 'beginner', concepts: ['ad.dns'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/operate'],
        prompt: 'Type the repadmin command that prints, for every DC, the largest delta and fails/total in one summary.',
        accept: ['repadmin /replsummary', /^repadmin(\.exe)?\s+\/replsum(mary)?$/i], placeholder: 'command',
        explanation: '`repadmin /replsummary` is the overview. `repadmin /showrepl` gives the per-partner detail.',
      },
      {
        id: 'ad-kerberos-replication-d2', kind: 'text', level: 'beginner', concepts: ['ad.dns', 'ops.recovery'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/internals'],
        prompt: 'How many days is the tombstone lifetime in a forest created on Windows Server 2003 SP1 or later?',
        accept: ['180', '180 days'], placeholder: 'days',
        explanation: '180 days. It is also the maximum age of a DC that has been offline, or of a backup you can restore, before it risks reintroducing deleted objects.',
      },
      {
        id: 'ad-kerberos-replication-d3', kind: 'single', level: 'intermediate', concepts: ['ad.dns', 'ops.recovery'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/troubleshoot'],
        prompt: 'A DC that was switched off in a cupboard for eight months is back. `repadmin /showrepl` shows error **8614** (tombstone lifetime exceeded). What do you do?',
        options: [
          { text: 'Keep it isolated from replication, then demote it (forcibly if needed) and rebuild it', correct: true },
          { text: 'Force replication with repadmin /syncall /AdeP', misconception: 'Forcing it could reintroduce objects deleted while it was off (lingering objects). Replication refuses for exactly that reason.' },
          { text: 'Raise the tombstone lifetime to one year', misconception: 'That doesn\'t undo the deletions the DC missed; it only widens the window for the next stale DC.' },
        ],
        explanation: 'Eight months is longer than 180 days. A DC past the tombstone lifetime must not rejoin replication; rebuild it.',
      },
      {
        id: 'ad-kerberos-replication-d4', kind: 'single', level: 'intermediate', concepts: ['ad.gpo', 'ad.dns'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/internals'],
        prompt: '`repadmin /replsummary` shows 0 fails on both DCs, but clients using dc02 apply an older version of a GPO than clients using dc01. dc02\'s DFS Replication log has event **2213**. What is wrong?',
        options: [
          { text: 'SYSVOL replication by DFSR is paused on dc02 after a dirty shutdown, so its GPO files are stale', correct: true },
          { text: 'AD replication is broken', misconception: 'repadmin shows AD replication healthy. SYSVOL is replicated separately, by DFSR.' },
          { text: 'The clients\' Group Policy service is stopped', misconception: 'The clients do apply policy, only an older version. The difference follows the DC, not the client.' },
        ],
        explanation: 'AD healthy plus DFSR broken leaves the GPO version in AD out of step with the files on that DC. Follow the 2213 event text to resume replication after checking the database.',
      },
      {
        id: 'ad-kerberos-replication-d5', kind: 'multi', level: 'advanced', concepts: ['ad.dns', 'fw.path'], learn: ['lesson/ad-kerberos/skills', 'lesson/ad-kerberos/troubleshoot'],
        prompt: 'dc02 reports **(1722) The RPC server is unavailable** for its partner dc01. Which causes fit? Select all that apply.',
        options: [
          { text: 'dc01 is switched off or has crashed', correct: true },
          { text: 'A firewall between the DCs blocks TCP 135 or the dynamic RPC range 49152–65535', correct: true },
          { text: 'dc02 cannot resolve dc01\'s _msdcs CNAME', misconception: 'A DNS lookup failure is reported as 8524. 1722 means the name resolved but RPC didn\'t answer.' },
          { text: 'dc02 has been offline longer than the tombstone lifetime', misconception: 'That is error 8614.' },
        ],
        explanation: '1722 is reachability: the partner itself, or RPC ports on the path. Test with `Test-NetConnection dc01.corp.lab -Port 135` from dc02.',
      },
    ],
  },
];
