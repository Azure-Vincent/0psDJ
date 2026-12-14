// Primers for the Windows, identity and container lessons.

import type { Primer } from '../types';

export const WINDOWS_RDP_PRIMER: Primer = {
  oneLiner: '**Remote Desktop** (RDP) lets you use a Windows server\'s desktop over the network, on TCP port 3389. It only works when four things are true: the feature is on, its service is running, the firewall allows it, and the user has the right to log on remotely.',
  analogy: `
Picture a meeting room with a front desk. The room has to be open (Remote Desktop enabled). Someone has to be at the desk (the TermService service). The building's door has to let you in: that's Windows Defender Firewall, which has different rules depending on whether the building thinks it's at home, at work or in public (the **network profile**). And your name has to be on the guest list (the "Remote Desktop Users" group).

These checks happen in order, one after the other. Whichever one fails decides the error message you get.`,
  ideas: [
    {
      title: 'PowerShell works with objects',
      explain: 'Cmdlets like `Get-Service` don\'t return text. They return objects that have properties. You then filter those objects and choose the properties you want with the pipeline (`Where-Object`, `Select-Object`, `Format-Table`).',
      example: 'Here\'s what that looks like on win01. We take the TermService object and pick three of its properties:\n```\nPS> Get-Service TermService | Select-Object Name, Status, StartType\n\nName        Status  StartType\n----        ------  ---------\nTermService Running Manual\n```',
    },
    {
      title: 'Firewall rules depend on the network profile',
      explain: 'Windows classifies each connection as **Domain**, **Private** or **Public**, and a firewall rule applies to some of those profiles only. On Public, the Remote Desktop rules are usually off.',
      example: '`Get-NetConnectionProfile` shows `NetworkCategory : Private` for Ethernet0. If that changes to Public after a network change, RDP is blocked, even though the rule "Remote Desktop - User Mode (TCP-In)" is still enabled for Private.',
    },
    {
      title: 'The connection has stages, and each one has its own error',
      explain: 'An RDP connection goes through TCP to 3389 → TLS → Network Level Authentication (this is where the password is checked) → the logon right. FreeRDP\'s error code tells you which stage you got to.',
      example: 'ERRCONNECT_CONNECT_TRANSPORT_FAILED means TCP never connected (the firewall). ERRCONNECT_LOGON_FAILURE means a wrong password. ERRINFO_SERVER_INSUFFICIENT_PRIVILEGES means you authenticated, but you\'re not allowed to log on remotely.',
    },
    {
      title: 'Event logs are the server\'s diary',
      explain: 'Each kind of event has its place. Logons are in the **Security** log (4624 for a success, 4625 for a failure, with a status code). Service problems are in the **System** log. RDP details are in the TerminalServices logs.',
      example: 'Run `Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4625} -MaxEvents 1 | Format-List Message`. It shows you why the last logon failed, and which address it came from.',
    },
  ],
  walkthrough: {
    title: 'alice connects from ws01 with "xfreerdp /v:win01.corp.lab /u:alice"',
    steps: [
      { label: 'TCP 3389', detail: 'ws01 opens a connection to 10.0.20.30:3389. The firewall on win01 has to allow it for the current profile.' },
      { label: 'TLS', detail: 'win01 presents its self-signed RDP certificate. The first time, xfreerdp asks you to accept it.' },
      { label: 'Network Level Authentication', detail: 'The password is checked here, before any session is created. A wrong password ends the attempt at this step, and win01 logs 4625.' },
      { label: 'The logon right', detail: 'win01 checks that alice is allowed to "log on through Remote Desktop Services". That means being a member of Administrators or of Remote Desktop Users.' },
      { label: 'The session', detail: 'A desktop session starts, and win01 logs 4624 with Logon Type 10 (RemoteInteractive). You can see the session listed by `qwinsta`.' },
    ],
  },
  misconceptions: [
    { myth: 'If I can ping the server, RDP must be reachable.', truth: 'ICMP and TCP 3389 are covered by separate firewall rules, and the profile matters too. Test the port itself with `Test-NetConnection win01 -Port 3389` or `nc -zv win01 3389`.' },
    { myth: 'Adding the user to Administrators is the fix for "not authorized for remote login".', truth: 'It does work, but it gives them full control of the server. Add them to Remote Desktop Users instead.' },
    { myth: 'PowerShell output is plain text that I can grep.', truth: 'It\'s objects, not text. Select the properties you want (`Select-Object`) instead of parsing the formatted table.' },
  ],
  checks: [
    { q: 'Which TCP port does RDP use by default?', a: 'Port 3389.' },
    { q: 'Which local group gives someone the right to log on with RDP without making them an administrator?', a: 'Remote Desktop Users.' },
    { q: 'Which Security event ID records a failed logon?', a: 'Event 4625.' },
    { q: 'RDP stopped working after the server\'s network changed, even though the rules are enabled. What do you check?', a: 'The network profile (`Get-NetConnectionProfile`). The rules may not apply to the new profile (e.g. Public).' },
  ],
};

export const AD_KERBEROS_PRIMER: Primer = {
  oneLiner: '**Active Directory** is the central list of users, groups and computers in a Windows domain. Each member finds the **domain controller** through DNS, trusts it through a machine password (the secure channel), and sends every domain logon to it to be checked.',
  analogy: `
Picture a company with a central HR office (the domain controller). Every branch office (a member server) has a phone line to HR, and a code word that only it and HR know (the **secure channel**). When an employee shows up at a branch with their company badge, the branch calls HR to check it.

How does the branch know which number to call? It looks HR up in the company phone book (**DNS**, the SRV records). If the phone book is the wrong one, the code word is wrong or HR can't be reached, no employee can log in at that branch. Local guest accounts still work, though.`,
  ideas: [
    {
      title: 'Members find the DC through DNS',
      explain: 'A member asks **its own DNS servers** for the SRV record `_ldap._tcp.dc._msdcs.<domain>`. Only the DNS servers that host the AD zone can answer that question. That\'s why members must use the domain\'s DNS servers.',
      example: 'Take win01 with dc01 (10.0.20.5) as its DNS server. `Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.ad.corp.lab` → dc01.ad.corp.lab port 389. Now give it ns1 (10.0.10.53) instead: you get "DNS name does not exist", and domain logons fail.',
    },
    {
      title: 'Joining creates a computer account and a secure channel',
      explain: '`Add-Computer` creates WIN01$ in AD, with a password that only win01 and the DC know. win01 changes that password automatically every 30 days. If the two copies ever differ, the trust is broken.',
      example: 'Suppose you revert win01 to an old snapshot. That restores an old machine password, so `Test-ComputerSecureChannel` → False. To fix it, run `Test-ComputerSecureChannel -Repair -Credential CORP\\Administrator`.',
    },
    {
      title: 'Access is granted to groups',
      explain: 'It works in two steps. Users go into groups in AD (RDP-Users), and servers grant rights to those groups (win01\'s local Remote Desktop Users contains CORP\\RDP-Users). So when you remove someone from the AD group, their access is removed everywhere.',
      example: 'On dc01, `Get-ADGroupMember RDP-Users` lists alice. On win01, `Get-LocalGroupMember "Remote Desktop Users"` lists CORP\\RDP-Users.',
    },
    {
      title: 'Lockout protects passwords',
      explain: 'After 5 wrong passwords, the account is locked. Watch out for a device with an old saved password: it can lock an account again and again. To help you find it, the DC records which computer sent the bad passwords (event 4740).',
      example: 'alice changed her password, but her old laptop keeps retrying with the old one. `Search-ADAccount -LockedOut` lists her, and `Unlock-ADAccount alice` unlocks her. The old laptop still has to be updated.',
    },
  ],
  walkthrough: {
    title: 'CORP\\alice logs on to win01 with Remote Desktop',
    steps: [
      { label: 'Find a DC', detail: 'win01 asks dc01 (its DNS server) for _ldap._tcp.dc._msdcs.ad.corp.lab, and the answer is dc01.ad.corp.lab.' },
      { label: 'Use the secure channel', detail: 'Netlogon on win01 already has an authenticated channel to dc01. That channel uses WIN01$\'s machine password.' },
      { label: 'Check the password', detail: 'This is Network Level Authentication. win01 passes alice\'s NTLM response on to dc01 (pass-through), and dc01 checks the password and the state of the account (enabled, not locked).' },
      { label: 'Get Kerberos tickets', detail: 'For the logon itself, win01 asks dc01\'s KDC (port 88) for a TGT for alice, and then for a ticket to host/win01. Two things can get in the way here. If win01\'s clock is more than 5 minutes off, the KDC refuses ("There is a time and/or date difference"). If no KDC answers at all, Windows falls back to NTLM.' },
      { label: 'Collect the groups and check the right', detail: 'dc01 returns alice\'s groups (RDP-Users). win01 sees that RDP-Users is in its local Remote Desktop Users group, so the logon right is granted.' },
      { label: 'The session', detail: 'win01 writes Security event 4624 with CORP\\alice. Every failure along the way has its own status code in 4625.' },
    ],
  },
  misconceptions: [
    { myth: 'Members can use any DNS server, as long as it resolves Internet names.', truth: 'They have to use AD-integrated DNS (the DCs), which forward everything else. With any other server, they can\'t find the domain.' },
    { myth: 'Rejoining the domain is the fix for every trust error.', truth: 'Repairing the secure channel is enough, and it keeps the computer account and its group memberships.' },
    { myth: 'Resetting a locked user\'s password fixes the lockout.', truth: 'Unlock the account instead: the user knows their password. Then find and fix the device that keeps sending the old password.' },
  ],
  checks: [
    { q: 'Which DNS record does a member query to find a domain controller?', a: 'The SRV record _ldap._tcp.dc._msdcs.<domain>.' },
    { q: 'What does Test-ComputerSecureChannel check?', a: 'That the member\'s machine account password matches the one in AD, i.e. that the secure channel works.' },
    { q: 'Domain users fail on win01, but local accounts work. Name two possible causes.', a: 'Either win01 can\'t find or reach a DC (DNS, firewall), or its secure channel is broken.' },
    { q: 'Why grant rights to groups instead of to individual users?', a: 'Because access is then managed in one place (group membership) instead of on every server.' },
  ],
};

export const KERBEROS_PRIMER: Primer = {
  oneLiner: '**Kerberos** lets you prove who you are once, with your password, and after that use **tickets** to log in to services without sending your password again. A central **KDC** issues the tickets. Two conditions apply: clocks must agree within 5 minutes, and the KDC is found through DNS.',
  analogy: `
Think of a festival wristband. At the entrance you show your ID once (your password, to the KDC) and you get a wristband that's valid for the day (the **TGT**, or ticket-granting ticket). At each stage, you show the wristband at a booth (the KDC again) and get a ticket for that specific stage (a **service ticket**). The stage staff can check that ticket themselves, without calling the entrance.

Tickets have times printed on them. So if a stage's clock is very wrong, every ticket looks expired or not yet valid (that's **clock skew**).`,
  ideas: [
    {
      title: 'Principals and realms',
      explain: 'Every user and every service is a **principal** in a **realm**. For example, alice@CORP.LAB is a user, and host/srv01.corp.lab@CORP.LAB is the SSH service on srv01. Realm names are written in capitals.',
      example: 'On ns1 (the KDC), `kadmin.local -q "listprincs"` lists alice@CORP.LAB, host/srv01.corp.lab@CORP.LAB and krbtgt/CORP.LAB@CORP.LAB. That last one is the key the KDC uses for TGTs.',
    },
    {
      title: 'kinit gets a TGT, klist shows your tickets',
      explain: 'Three commands cover the everyday work. `kinit` asks the KDC for a TGT, using your password. `klist` lists your tickets and when they expire. `kdestroy` throws them away.',
      example: 'Here\'s the sequence:\n```\n$ kinit\nPassword for alice@CORP.LAB:\n$ klist\nDefault principal: alice@CORP.LAB\n... krbtgt/CORP.LAB@CORP.LAB\n```\nThe krbtgt line is your TGT. Before kinit, klist says "No credentials cache found".',
    },
    {
      title: 'Services prove themselves with a keytab',
      explain: 'A service stores its key in a file called a **keytab**, and uses it to decrypt service tickets. One detail to remember: the key version (**kvno**) in the keytab must match the one on the KDC.',
      example: 'srv01\'s /etc/krb5.keytab holds host/srv01.corp.lab. If the key is changed on the KDC but the old keytab stays on srv01, Kerberos SSH logins fail, while passwords still work.',
    },
    {
      title: 'DNS SRV records and the clock',
      explain: 'Clients find the KDC by looking up `_kerberos._udp.<domain>` SRV records. And their clocks have to be within 5 minutes of the KDC\'s.',
      example: '`host -t SRV _kerberos._udp.corp.lab` → ns1.corp.lab port 88. As for the clock, a client that\'s 10 minutes off gets "Clock skew too great" from kinit.',
    },
  ],
  walkthrough: {
    title: 'alice logs in to srv01 with Kerberos instead of a password',
    steps: [
      { label: 'Find the KDC', detail: 'ws01 looks up _kerberos._udp.corp.lab, and finds ns1.corp.lab:88.' },
      { label: 'Get a TGT (AS exchange)', detail: 'alice runs `kinit` and types her password once. The KDC returns a TGT, encrypted so that only she can use it.' },
      { label: 'Get a service ticket (TGS exchange)', detail: 'ssh needs a ticket for host/srv01.corp.lab. ws01 shows the TGT to the KDC, and receives a ticket for that service.' },
      { label: 'Present it to srv01', detail: 'ssh sends the ticket (gssapi-with-mic). sshd decrypts it with the key in /etc/krb5.keytab, and that\'s how it knows this is alice.' },
      { label: 'Logged in, no password', detail: '`klist` now shows both tickets: the TGT, and the one for host/srv01.corp.lab.' },
    ],
  },
  misconceptions: [
    { myth: 'Kerberos sends my password to every service.', truth: 'Your password is used once, to get the TGT. After that, services only see tickets.' },
    { myth: 'Clock differences only matter for logs.', truth: 'Tickets carry timestamps, so a skew of more than 5 minutes makes authentication fail.' },
    { myth: 'If kinit works, logins to every service will work.', truth: 'Each service also needs a correct keytab and principal name. A stale keytab breaks only that one service.' },
  ],
  checks: [
    { q: 'What does a TGT let you do?', a: 'It lets you ask the KDC for service tickets without typing your password again.' },
    { q: 'Which port does the KDC listen on?', a: 'Port 88 (UDP and TCP).' },
    { q: 'kinit says "Clock skew too great". What do you fix?', a: 'The time on the client (or on the KDC): the two must be within 5 minutes of each other (NTP).' },
    { q: 'Where does a service keep its Kerberos key?', a: 'In a keytab file, e.g. /etc/krb5.keytab.' },
  ],
};

export const DOCKER_PRIMER: Primer = {
  oneLiner: 'A **container** is a process that runs with its own view of files and network, and it\'s started from an **image**. Docker connects containers to a private bridge network, so on its own a container can\'t be reached from outside the host. What makes it reachable is **publishing a port** (`-p 8080:80`).',
  analogy: `
An image is a sealed meal kit with the recipe, and a container is one meal cooked from it. You can cook many meals from one kit, and throwing a meal away doesn't change the kit. Anything you want to keep (the leftovers) goes in a labelled box in the fridge: that's a **volume**.

Now the network. Each container lives in a flat inside an apartment block (the docker bridge network). The block has one street door (the host's address). What **publishing** a port does is put a sign on that street door: "visitors for 8080, go to flat 172.17.0.2 door 80".`,
  ideas: [
    {
      title: 'Images and containers',
      explain: 'An **image** is a set of read-only layers (the OS files, the application). A **container** adds a writable layer and runs a process. When you remove the container, that writable layer goes with it.',
      example: '`docker run -d --name web nginx:1.25` starts a container from the nginx image, and `docker ps` shows it. `docker rm -f web` deletes it, along with any file that was written inside it.',
    },
    {
      title: 'Container networking: the bridge and published ports',
      explain: 'By default, a container gets a private address on the docker0 bridge (172.17.0.0/16), and that address is reachable from the host only. `-p HOSTPORT:CONTAINERPORT` adds NAT rules, so that the host forwards connections to the container.',
      example: '`docker run -d -p 8080:80 nginx` → http://<host>:8080/ reaches nginx inside the container. Without `-p`, curl from another machine gets "Connection refused".',
    },
    {
      title: 'The app must listen on 0.0.0.0 inside the container',
      explain: 'Inside a container, "localhost" is the container itself. So an app that listens only on 127.0.0.1 can\'t be reached through the published port.',
      example: 'A Flask app started with the default host, 127.0.0.1, works from `docker exec` but returns "Connection reset" through -p 5000:5000. The fix is to start it with `--host 0.0.0.0`.',
    },
    {
      title: 'Logs and state',
      explain: '`docker logs` shows you what the process wrote to stdout/stderr. `docker inspect` shows the configuration and exit codes. And any data that must survive goes in **volumes**.',
      example: 'Say a database container keeps restarting. `docker logs db` shows "data directory has wrong ownership", and `docker inspect db` shows the volume mount and RestartCount.',
    },
  ],
  walkthrough: {
    title: 'Publishing a web container and reaching it from another machine',
    steps: [
      { label: 'Start it', detail: 'Run `docker run -d --name web -p 8080:80 nginx:1.25`. Docker pulls the image if it needs to, then starts nginx in a new container.' },
      { label: 'Check that it runs', detail: '`docker ps` shows `0.0.0.0:8080->80/tcp` in the PORTS column. That\'s the published port.' },
      { label: 'Test on the host', detail: '`curl -I http://localhost:8080/` → 200. That proves two things: the container works, and so does the port mapping.' },
      { label: 'Test from another machine', detail: 'Run curl http://<host>:8080/ from a client. If this fails while the test on the host works, look at the host firewall and the path, not at the container.' },
      { label: 'Read the logs', detail: '`docker logs web` shows each request line that nginx logged.' },
    ],
  },
  misconceptions: [
    { myth: 'Files I change inside a container are saved.', truth: 'Only until the container is removed. For data that must persist, use volumes.' },
    { myth: 'EXPOSE in the Dockerfile publishes the port.', truth: 'EXPOSE is documentation, nothing more. Only `-p` (or `ports:` in Compose) publishes a port on the host.' },
    { myth: 'A container is a small virtual machine.', truth: 'It\'s a process running on the host\'s own kernel, with isolated namespaces. There\'s no separate kernel inside the container.' },
  ],
  checks: [
    { q: 'What does `-p 8080:80` mean?', a: 'It means connections to port 8080 on the host are forwarded to port 80 in the container.' },
    { q: 'An app in a container listens on 127.0.0.1:5000. Can clients reach it through -p 5000:5000?', a: 'No. It has to listen on 0.0.0.0 inside the container.' },
    { q: 'Where do you put important data so that it survives `docker rm`?', a: 'In a volume (or a bind mount).' },
    { q: 'Which command shows you a container\'s output?', a: '`docker logs <container>`' },
  ],
};
