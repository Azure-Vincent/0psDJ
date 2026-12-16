import type { Skill } from '../types';

// Core skills of the Windows Server administration and RDP lesson. Lab: domain corp.lab, member
// server app01 10.0.20.21, DC dc01 10.0.20.5, client WS01 10.0.10.25 (Windows Server 2022,
// Windows 11 23H2). Simulated standalone server win01 10.0.20.30.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'windows-rdp-client-error',
    title: 'Place an RDP failure on the right stage from the client\'s message',
    why: 'Every stage of an RDP connection fails with its own wording. Reading the message correctly sends you straight to DNS, the network, NLA, the password or the user rights, instead of checking all of them.',
    teach: `
An RDP connection with NLA goes through the same stages every time, in this order. Each stage can only fail once all the stages before it have worked, so the message tells you how far the connection got.

1. **Name**: the client resolves app01.corp.lab. Failure: "Remote Desktop can't find the computer". Look at DNS.
2. **TCP to 3389**: the client opens a connection to the listener. Failure: "Remote Desktop can't connect to the remote computer for one of these reasons". The message lists possibilities because the client only knows that nothing accepted the connection: a firewall, RDP disabled, TermService stopped, or a listener on another port.
3. **Security negotiation and TLS**: the server picks CredSSP (NLA) and presents its certificate. Failures: "requires Network Level Authentication, which your computer does not support", or the warning "The identity of the remote computer cannot be verified" (self-signed certificate, or a name that doesn't match it).
4. **Authentication (CredSSP, inside TLS)**: Kerberos or NTLM checks the password. Failures: "The logon attempt failed" (credentials), "There is a time and/or date difference" (Kerberos clock skew), "The Local Security Authority cannot be contacted" (the server can't reach a DC), the CredSSP encryption oracle message (patch levels differ).
5. **Authorisation**: the server's LSA checks "Allow log on through Remote Desktop Services". Failure: "To sign in remotely, you need the right to sign in through Remote Desktop Services".
6. **Session**: Winlogon builds the desktop.

Two habits make this work. Ask for the exact text (a screenshot), because "it doesn't work" could be any row. And remember that every message from stage 3 onwards proves stages 1 and 2 worked: TCP 3389 was open, so the firewall, the service and the listener are fine.
`,
    example: {
      problem: 'A colleague on WS01 runs `mstsc /v:10.0.20.21` and gets "The identity of the remote computer cannot be verified. Do you want to connect anyway?" Connecting with `mstsc /v:app01.corp.lab` gives no warning. Which stage is this, and what does it tell you?',
      steps: [
        'The warning is about the server\'s certificate, which is presented in the **TLS** handshake (stage 3).',
        'So stages 1 and 2 worked: the client reached TCP 3389, and the service, listener and firewall are fine.',
        'The client accepts the server\'s identity if the certificate is valid for the name typed, or if Kerberos authenticated the server. The certificate RDS uses has the subject CN=app01.corp.lab, so the name typed (10.0.20.21) doesn\'t match it.',
        'Kerberos needs a service name (TERMSRV/app01.corp.lab), so with an IP address NLA falls back to NTLM, which does not prove who the server is. By name, Kerberos proves it, which is why that connection gives no warning.',
      ],
      answer: 'It is the TLS stage: with an IP address the name doesn\'t match the certificate and NLA falls back to NTLM, so nothing verifies the server. Connect by the server\'s name, which also lets NLA use Kerberos.',
    },
    drills: [
      {
        id: 'windows-rdp-client-error-d1', kind: 'single', level: 'beginner', concepts: ['win.rdp', 'ad.kerberos'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/troubleshoot'],
        prompt: 'A user connecting to app01 gets "There is a time and/or date difference between the client and server." Which stage failed?',
        options: [
          { text: 'Authentication: Kerberos inside NLA rejected the clocks', correct: true },
          { text: 'The TCP connection to 3389', misconception: 'A TCP failure produces "can\'t connect to the remote computer". This message appears during authentication, after TCP and TLS worked.' },
          { text: 'User rights on app01', misconception: 'User rights are checked after authentication succeeds. A time error stops the logon before that.' },
          { text: 'Name resolution', misconception: 'A DNS failure says "can\'t find the computer". Here the client already reached the server.' },
        ],
        explanation: 'Kerberos rejects clocks more than 5 minutes apart. The message comes from the authentication stage (CredSSP), so check `w32tm /query /status` on the client, app01 and the DC.',
      },
      {
        id: 'windows-rdp-client-error-d2', kind: 'text', level: 'beginner', concepts: ['win.rdp', 'dns.resolution'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/troubleshoot'],
        prompt: 'mstsc on WS01 says: Remote Desktop can\'t find the computer "app02.corp.lab". Type the PowerShell command you run first on WS01 to test the cause.',
        accept: ['Resolve-DnsName app02.corp.lab', /^resolve-dnsname\s+(-name\s+)?app02\.corp\.lab(\s+(-type\s+a|-dnsonly))*$/i, /^nslookup\s+app02\.corp\.lab$/i],
        placeholder: 'command',
        explanation: '"Can\'t find the computer" is the name stage. `Resolve-DnsName app02.corp.lab` shows what the resolver returns for the name, or the DNS error when it fails (add `-DnsOnly` to leave out LLMNR and NetBIOS), so you see whether DNS has the record.',
      },
      {
        id: 'windows-rdp-client-error-d3', kind: 'order', level: 'intermediate', concepts: ['win.rdp', 'tcp.handshake'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/internals'],
        prompt: 'Put the stages of an RDP connection with NLA in the order they happen.',
        items: ['DNS lookup of app01.corp.lab', 'TCP connection to port 3389', 'TLS handshake: the server presents its certificate', 'CredSSP authentication with Kerberos or NTLM', 'LSA checks "Allow log on through Remote Desktop Services"', 'Winlogon creates the desktop session'],
        explanation: 'Name, then TCP, then TLS, then authentication inside TLS, then the user right, then the session. With NLA the password is checked before any session exists.',
      },
      {
        id: 'windows-rdp-client-error-d4', kind: 'multi', level: 'intermediate', concepts: ['win.rdp', 'tcp.handshake'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/troubleshoot'],
        prompt: 'Which client messages prove that the TCP connection to port 3389 worked, so the firewall, TermService and the listener are not the problem? Select all that apply.',
        options: [
          { text: 'The logon attempt failed', correct: true },
          { text: 'To sign in remotely, you need the right to sign in through Remote Desktop Services', correct: true },
          { text: 'The identity of the remote computer cannot be verified', correct: true },
          { text: 'Remote Desktop can\'t connect to the remote computer for one of these reasons', misconception: 'This is the message for a TCP connection that failed: firewall, RDP disabled, service stopped or wrong port.' },
          { text: 'Remote Desktop can\'t find the computer', misconception: 'This fails at name resolution, before any TCP connection is tried.' },
        ],
        explanation: 'Certificate warnings, password failures and user-rights refusals all happen inside an established connection to 3389. Only "can\'t find" and "can\'t connect" come before it.',
      },
    ],
  },
  {
    id: 'windows-rdp-service-state',
    title: 'Read a service\'s status, startup type and Service Control Manager events',
    why: 'When RDP stops answering, the first question on the server is whether TermService runs and why it stopped. Status, startup type and the System log answer that between them.',
    teach: `
Windows keeps two separate facts about a service, the same way systemd separates \`active\` from \`enabled\`:

- **Status** is what is true **now**: Running or Stopped.
- **StartType** is what happens **at boot**: Automatic, Automatic (Delayed Start), Manual (started on demand) or Disabled (cannot be started at all; trying gives error 1058).

Read them together. Running with Disabled means it works now and won't come back after a reboot. Stopped with Manual is normal for many services, and only a fault if something needs it running.

Next, read **why** it changed. The Service Control Manager writes to the System log:
1. **7036**: entered the running or stopped state (a normal start or stop).
2. **7040**: the start type was changed (someone disabled it, and the event says from what to what).
3. **7000**: failed to start, with the Win32 error.
4. **7001**: it depends on another service, which failed to start. Look at **that** service.
5. **7009**: timed out while starting.
6. **7031**: terminated unexpectedly, and a recovery action will be taken. **7034**: the same, with no recovery action configured.

Finally, **dependencies**. TermService needs RPCSS, and UmRdpService depends on TermService. \`Get-Service TermService -RequiredServices\` and \`-DependentServices\` show both directions. Because of the dependent, stopping or restarting TermService needs \`-Force\`, and doing that disconnects every RDP session, so run it from the console or over WinRM. In PowerShell always type \`sc.exe\`: plain \`sc\` is an alias of Set-Content.
`,
    example: {
      problem: 'From the hypervisor console of app01 you see this. What happened, and what do you do?\n```\nPS C:\\> Get-Service TermService | Format-Table Name, Status, StartType\nName        Status StartType\n----        ------ ---------\nTermService Stopped   Manual\n\nPS C:\\> Get-WinEvent -FilterHashtable @{LogName="System"; ProviderName="Service Control Manager"; Id=7034} -MaxEvents 1 | Format-List Message\nMessage : The Remote Desktop Services service terminated unexpectedly.  It has done this 1 time(s).\n```',
      steps: [
        'Status Stopped: nothing answers RDP right now, which matches clients getting "can\'t connect".',
        'StartType Manual is the default for TermService on current versions, so nobody disabled it (there would also be a 7040 event).',
        'Event 7034 means the service **crashed**, and no recovery action was configured (with one it would be 7031).',
        'Start it again from the console: `Start-Service TermService`, then confirm with `Get-Service TermService, UmRdpService` and `qwinsta`.',
        'Then look at the Application and System logs around the crash time for the cause, and consider a recovery action so it restarts by itself.',
      ],
      answer: 'TermService crashed (7034, no recovery action) and stayed stopped. Start it from the console or WinRM, verify the listener, then investigate the crash.',
    },
    drills: [
      {
        id: 'windows-rdp-service-state-d1', kind: 'single', level: 'beginner', concepts: ['win.services'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/internals'],
        prompt: '`Get-Service TermService` shows Status **Running**, StartType **Disabled**. What happens to RDP?',
        options: [
          { text: 'It works now, but after the next reboot TermService will not start', correct: true },
          { text: 'It stops working immediately', misconception: 'StartType only decides what happens at boot or when something tries to start the service. A running service keeps running.' },
          { text: 'Nothing: StartType has no effect while RDP is enabled in the registry', misconception: 'A Disabled service cannot be started at all (error 1058), whatever fDenyTSConnections says.' },
        ],
        explanation: 'Status is now, StartType is at boot. Someone changed the start type (look for event 7040); set it back to Manual before the next reboot.',
      },
      {
        id: 'windows-rdp-service-state-d2', kind: 'text', level: 'beginner', concepts: ['win.services'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/internals'],
        prompt: 'Which System log event ID says a service "terminated unexpectedly" **and** that a corrective action will be taken?',
        accept: ['7031'], placeholder: 'event ID',
        explanation: '7031 is an unexpected termination with a recovery action configured. 7034 is the same without one.',
      },
      {
        id: 'windows-rdp-service-state-d3', kind: 'text', level: 'intermediate', concepts: ['win.services'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/operate'],
        prompt: 'Before restarting TermService you want to see which services will stop with it. Type the PowerShell command.',
        accept: ['Get-Service TermService -DependentServices', /^get-service\s+(-name\s+)?termservice\s+-dependentservices$/i, /^get-service\s+-dependentservices\s+(-name\s+)?termservice$/i, /^sc\.exe\s+enumdepend\s+termservice$/i, /^\(get-service\s+(-name\s+)?termservice\)\.dependentservices$/i],
        placeholder: 'command',
        explanation: '`-DependentServices` lists what depends on TermService (UmRdpService). `-RequiredServices` would show the other direction (RPCSS).',
      },
      {
        id: 'windows-rdp-service-state-d4', kind: 'single', level: 'intermediate', concepts: ['win.services', 'win.rdp'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/internals'],
        prompt: 'The System log shows: "The Remote Desktop Services service depends on the Remote Procedure Call (RPC) service which failed to start." (event 7001). Where do you look?',
        options: [
          { text: 'At the RPC service (RPCSS) and why it failed to start', correct: true },
          { text: 'At TermService\'s own configuration in the RDP-Tcp key', misconception: '7001 says TermService could not start because a service it needs failed. TermService\'s settings are not the cause.' },
          { text: 'At UmRdpService', misconception: 'UmRdpService depends on TermService, not the other way round. The event names RPC as the failed dependency.' },
        ],
        explanation: '7001 points at the dependency. Fix the service it names first; TermService can only start once RPCSS runs.',
      },
      {
        id: 'windows-rdp-service-state-d5', kind: 'single', level: 'advanced', concepts: ['win.services', 'ops.recovery'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/operate'],
        prompt: 'In an RDP session on app01, `Restart-Service TermService` prints "Cannot stop service ... because it has dependent services. It can only be stopped if the Force flag is set." What is the right next step?',
        options: [
          { text: 'Run Restart-Service TermService -Force from the console or with Invoke-Command over WinRM, after warning logged-on users', correct: true },
          { text: 'Add -Force and run it again in the same RDP session', misconception: 'With -Force it works, and it disconnects your own session. If TermService fails to start again you have no way back in.' },
          { text: 'Stop UmRdpService first, then TermService, in the same RDP session', misconception: 'Stopping TermService still disconnects every session, including yours. The safe part is where you run it from, not the order.' },
          { text: 'Set TermService to Disabled and reboot', misconception: 'Disabled would stop it ever starting again. A reboot is a much bigger outage than a service restart.' },
        ],
        explanation: 'UmRdpService depends on TermService, so -Force is needed. Restarting it drops all RDP sessions, so do it from somewhere that does not depend on RDP.',
      },
    ],
  },
  {
    id: 'windows-rdp-listener-check',
    title: 'Confirm that RDP is enabled, listening on the expected port and allowed by the firewall',
    why: 'When TCP 3389 doesn\'t answer, the cause is on the server: RDP switched off (locally or by policy), no listener, a moved port, or a firewall rule that doesn\'t apply in the active profile.',
    teach: `
Check these four things in order on the server, from the console or over WinRM. Each one depends on the one before.

1. **Enabled.** \`fDenyTSConnections\` under \`HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\`: 0 allows, 1 denies. Then look in the **policy** key \`HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services\`. A value there comes from Group Policy and overrides the local one, so a local 0 means nothing if the policy says 1. "Unable to find the specified registry key or value" for the policy key is normal: no policy sets it.
2. **Listener.** \`qwinsta\` must show a line \`rdp-tcp ... 65536 Listen\`. No such line means no listener: RDP disabled, TermService stopped, or a broken RDP-Tcp key.
3. **Port.** \`PortNumber\` in the RDP-Tcp key. \`reg query\` shows DWORDs in **hexadecimal**, so convert it: multiply each hex digit by its place value (256, 16, 1). 0xd3d is 13 × 256 + 3 × 16 + 13 = 3328 + 48 + 13 = **3389**. Any other value means clients must use \`app01:<port>\` and the built-in firewall rules (3389 only) don't cover it.
4. **Firewall in the active profile.** \`Get-NetFirewallRule -DisplayGroup "Remote Desktop"\` shows Enabled and Profile for each rule; \`Get-NetConnectionProfile\` shows the active category. A rule for Domain only does nothing while the adapter is Public, which happens when the server can't reach a DC at boot.

\`Get-NetTCPConnection -LocalPort 3389 -State Listen\` is the socket-level check, the Windows equivalent of \`ss -tlnp\`. Its OwningProcess should be TermService's PID (\`sc.exe queryex TermService\`).
`,
    example: {
      problem: 'Clients get "can\'t connect" to app01. TermService is Running. On the console you see:\n```\nC:\\> reg query "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server" /v fDenyTSConnections\n    fDenyTSConnections    REG_DWORD    0x0\nC:\\> qwinsta\n SESSIONNAME       USERNAME                 ID  STATE   TYPE        DEVICE\n services                                    0  Disc\n>console           Administrator             1  Active\n rdp-tcp                                 65536  Listen\nC:\\> reg query "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp" /v PortNumber\n    PortNumber    REG_DWORD    0xd3e\n```',
      steps: [
        'fDenyTSConnections is 0x0, so RDP is allowed locally (check the policy key too, but a policy 1 would also remove the listener).',
        '`rdp-tcp ... Listen` is present, so the listener exists.',
        'Convert the port: 0xd3e = 13 × 256 + 3 × 16 + 14 = 3328 + 48 + 14 = **3390**.',
        'So the listener is on 3390, while clients try 3389, and the built-in Remote Desktop rules only open 3389.',
        'Either return PortNumber to 3389 (0xd3d) and restart TermService, or add a firewall rule for 3390 and have clients use `mstsc /v:app01:3390`.',
      ],
      answer: 'RDP is enabled and listening, but on port 3390. Move it back to 3389 (with a TermService restart from the console or WinRM), or open 3390 and tell clients the port.',
    },
    drills: [
      {
        id: 'windows-rdp-listener-check-d1', kind: 'text', level: 'beginner', concepts: ['win.rdp'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/config'],
        prompt: '`reg query ...\\RDP-Tcp /v PortNumber` prints `PortNumber    REG_DWORD    0xd48`. Which TCP port is the listener on (in decimal)?',
        accept: ['3400'], placeholder: 'port',
        explanation: '0xd48 = 13 × 256 + 4 × 16 + 8 = 3328 + 64 + 8 = 3400.',
      },
      {
        id: 'windows-rdp-listener-check-d2', kind: 'text', level: 'beginner', concepts: ['win.rdp'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/config'],
        prompt: 'What does `reg query` show as the PortNumber value of a listener on the default port 3389? Type it as reg query prints it.',
        accept: ['0xd3d', 'd3d', '0x00000d3d', '0x0d3d'], placeholder: 'hex value',
        explanation: '3389 = 13 × 256 + 3 × 16 + 13, and 13 is d in hexadecimal: 0xd3d.',
      },
      {
        id: 'windows-rdp-listener-check-d3', kind: 'single', level: 'intermediate', concepts: ['win.rdp', 'ad.gpo'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/internals'],
        prompt: 'On app01, `fDenyTSConnections` is 0x0 in `HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server`, and 0x1 in `HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services`. What is the state of RDP, and where is the fix?',
        options: [
          { text: 'RDP is disabled by Group Policy; change the GPO setting "Allow users to connect remotely by using Remote Desktop Services"', correct: true },
          { text: 'RDP is enabled, because the local value is 0', misconception: 'The policy key overrides the local one. The local 0 is ignored while the policy value is 1.' },
          { text: 'RDP is disabled; delete the policy value with regedit', misconception: 'The GPO still sets it and writes the value back the next time policy is applied. Fix the GPO that sets it.' },
        ],
        explanation: 'Values under HKLM\\SOFTWARE\\Policies come from Group Policy and win. `gpresult /h` shows which GPO sets the RDS connection policy.',
      },
      {
        id: 'windows-rdp-listener-check-d4', kind: 'single', level: 'intermediate', concepts: ['win.rdp', 'win.firewall', 'ad.dns'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/troubleshoot'],
        prompt: 'app01\'s Remote Desktop rules are enabled with Profile **Domain**, and `Get-NetConnectionProfile` shows NetworkCategory **Public** since a reboot. What is the right fix?',
        options: [
          { text: 'Find out why app01 doesn\'t detect the domain network (usually its DNS can\'t reach a DC) and fix that', correct: true },
          { text: 'Enable the Remote Desktop rules for the Public profile', misconception: 'That opens RDP on any untrusted network the server joins, and leaves the domain detection fault (which also breaks other domain rules) in place.' },
          { text: 'Restart TermService', misconception: 'The service and listener are fine. The firewall rule doesn\'t apply in the active profile.' },
          { text: 'Move RDP to another port', misconception: 'A new port needs its own rule, which has the same profile problem. The cause is the network category.' },
        ],
        explanation: 'The Domain profile is chosen only when the adapter can reach a DC of the joined domain. Fix the DNS servers or the path to the DC, and the category returns to DomainAuthenticated.',
      },
      {
        id: 'windows-rdp-listener-check-d5', kind: 'multi', level: 'advanced', concepts: ['win.rdp', 'win.services'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/operate'],
        prompt: 'Which of these outputs prove that an RDP listener is actually accepting connections on app01? Select all that apply.',
        options: [
          { text: '`qwinsta` shows `rdp-tcp  65536  Listen`', correct: true },
          { text: '`Get-NetTCPConnection -LocalPort 3389 -State Listen` shows a socket owned by TermService\'s PID', correct: true },
          { text: '`Get-Service TermService` shows Running', misconception: 'TermService can run with no listener, for example when RDP is disabled (fDenyTSConnections = 1) or the RDP-Tcp key is broken. Running does not mean a listener exists.' },
          { text: '`fDenyTSConnections` is 0x0 in the local key', misconception: 'That is a setting, not proof. A policy value can override it, and a broken RDP-Tcp key leaves no listener anyway.' },
        ],
        explanation: 'Settings and service state are causes; the listener line in qwinsta and the listening socket are the evidence. Check the evidence, then the firewall.',
      },
    ],
  },
  {
    id: 'windows-rdp-read-events',
    title: 'Read the RDP and logon events to see how far a logon got',
    why: 'The client often shows a vague message. The server\'s logs show exactly which step succeeded last and, for a failure, the status code that names the reason.',
    teach: `
A successful RDP logon with NLA leaves a trail across several logs. Read it in order, and the first missing or failed entry is where the logon stopped.

1. **RdpCoreTS 131**: "The server accepted a new TCP connection from client *ip:port*". TCP worked.
2. **Security 4624, Logon Type 3** (network): the NLA pre-authentication. Or **RdpCoreTS 140** / **Security 4625**: authentication failed.
3. **RemoteConnectionManager 1149**: "User authentication succeeded" at the network level. It does **not** prove a session was created.
4. **Security 4624, Logon Type 10** (RemoteInteractive): the RDP session logon. A refusal here is a 4625 with Logon Type 10.
5. **LocalSessionManager 21** (session logon) and **22** (shell start). Later: **23** logoff, **24** disconnected, **25** reconnected.

For a failure, read the **Status** and **Sub Status** in 4625. Some reasons have their own Status; others share a general Status and the Sub Status names the exact reason:
- Sub Status **0xC000006A** (Status 0xC000006D, bad user name or password): wrong password.
- Status **0xC0000234**: account locked out.
- Sub Status **0xC0000072** (Status 0xC000006E, account restriction): account disabled.
- Status **0xC000015B**: the user has not been granted this logon type (the RDP user right is missing, or a Deny right applies).

Query them with a filter hashtable, which the event log service evaluates (much faster than piping everything to Where-Object): \`Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625; StartTime=(Get-Date).AddHours(-1)}\`. The Logon Type tells you which logon you are looking at: 10 for an RDP session, 3 for a network logon such as NLA, 7 for an unlock or reconnect.
`,
    example: {
      problem: 'h.lee reports that RDP to app01 "fails with my password". On app01 you find, in time order:\n```\nRdpCoreTS 131   The server accepted a new TCP connection from client 10.0.10.25:51822.\nSecurity  4625  An account failed to log on.\n                Logon Type:     3\n                Account Name:   h.lee\n                Account Domain: CORP\n                Status:         0xC0000234\n```',
      steps: [
        '131 is there, so TCP from WS01 reached the listener: network, firewall and service are fine.',
        'The failure is a 4625 with **Logon Type 3**: the NLA pre-authentication, before any session.',
        'Status **0xC0000234** means the account is **locked out**. It is not a wrong password (that would be 0xC000006A).',
        'Unlock the account in AD. Then look for the reason it locked: a stale saved credential on a client (`cmdkey /list`, delete `TERMSRV/app01.corp.lab`) keeps retrying the old password.',
      ],
      answer: 'The account is locked (4625, Logon Type 3, Status 0xC0000234) at the NLA stage. Unlock it and remove the stale saved credential that keeps locking it.',
    },
    drills: [
      {
        id: 'windows-rdp-read-events-d1', kind: 'text', level: 'beginner', concepts: ['win.rdp', 'win.services'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/internals'],
        prompt: 'Which Logon Type number does Security event 4624 show for the RDP **session** logon itself?',
        accept: ['10'], placeholder: 'number',
        explanation: 'Logon Type 10 is RemoteInteractive, the RDP session. Type 3 is the network logon used by NLA; 7 is an unlock or reconnect.',
      },
      {
        id: 'windows-rdp-read-events-d2', kind: 'single', level: 'beginner', concepts: ['win.rdp'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/internals'],
        prompt: 'A 4625 event for an RDP attempt shows **Status: 0xC000006D** and **Sub Status: 0xC000006A**. What is the cause?',
        options: [
          { text: 'Wrong password', correct: true },
          { text: 'Account locked out', misconception: 'A lockout is Status 0xC0000234.' },
          { text: 'The user lacks the RDP logon right', misconception: 'A missing logon right is Status 0xC000015B.' },
          { text: 'Account disabled', misconception: 'A disabled account is Sub Status 0xC0000072.' },
        ],
        explanation: 'Status 0xC000006D says the user name or password was bad, and Sub Status 0xC000006A narrows it to the password. Check what the user typed and any saved credential in the client (`cmdkey /list`).',
      },
      {
        id: 'windows-rdp-read-events-d3', kind: 'order', level: 'intermediate', concepts: ['win.rdp', 'win.services'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/visualize'],
        prompt: 'Put the events of a successful RDP logon with NLA in the order they are written.',
        items: ['RdpCoreTS 131: TCP connection accepted', 'RemoteConnectionManager 1149: user authentication succeeded', 'Security 4624 with Logon Type 10', 'LocalSessionManager 21: session logon succeeded', 'LocalSessionManager 22: shell start notification'],
        explanation: 'TCP first, then network-level authentication (1149), then the RemoteInteractive logon (4624 type 10), then the session (21) and its shell (22).',
      },
      {
        id: 'windows-rdp-read-events-d4', kind: 'single', level: 'intermediate', concepts: ['win.rdp'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/internals'],
        prompt: 'For session ID 3, the LocalSessionManager log shows event **24** at 12:05 and event **25** at 13:40, with no 23 in between. What happened?',
        options: [
          { text: 'The user disconnected at 12:05 and reconnected to the same session at 13:40; their programs kept running', correct: true },
          { text: 'The user logged off at 12:05 and logged on again at 13:40', misconception: 'A logoff is event 23, which ends the session and its programs. 24 is a disconnect, which keeps the session.' },
          { text: 'TermService crashed at 12:05 and was restarted at 13:40', misconception: 'A crash is logged by the Service Control Manager in the System log (7031/7034), not as LSM 24/25 for one session.' },
        ],
        explanation: '23 is logoff, 24 disconnect, 25 reconnection. A disconnected session keeps running until someone reconnects or logs it off.',
      },
      {
        id: 'windows-rdp-read-events-d5', kind: 'single', level: 'advanced', concepts: ['win.rdp', 'ad.kerberos'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/troubleshoot'],
        prompt: 'A contractor account can no longer RDP to app01. The 4625 event shows **Logon Type 3**, **Status 0xC000006E** and **Sub Status 0xC0000072**. What do you do?',
        options: [
          { text: 'Check in AD why the account is disabled, and enable it only if that is intended', correct: true },
          { text: 'Add the account to Remote Desktop Users', misconception: 'A missing right would be 0xC000015B on a Type 10 logon. This one failed at NLA because the account is disabled.' },
          { text: 'Reset the password', misconception: 'A wrong password is Sub Status 0xC000006A. A disabled account fails whatever the password.' },
          { text: 'Disable NLA so the user sees the sign-in screen', misconception: 'A disabled account still cannot log on, and disabling NLA removes protection for everyone.' },
        ],
        explanation: 'Sub Status 0xC0000072 means disabled. Contractor accounts are often disabled on purpose at the end of a contract, so find out why before re-enabling it.',
      },
    ],
  },
  {
    id: 'windows-rdp-user-rights',
    title: 'Work out whether an account is allowed to log on through Remote Desktop',
    why: 'After a correct password, the server still checks a user right. Baseline GPOs change that right on hundreds of servers at once, so you need to predict the result from the policy, not from trial and error.',
    teach: `
Two user rights decide whether an authenticated account may start an RDP session:
- **Allow log on through Remote Desktop Services** (SeRemoteInteractiveLogonRight). Default on member servers: **Administrators** and **Remote Desktop Users**. On domain controllers: **Administrators** only.
- **Deny log on through Remote Desktop Services** (SeDenyRemoteInteractiveLogonRight). Empty by default.

Work it out in three steps:
1. **Find the effective Allow list.** If a GPO defines the right, its list **replaces** the local one entirely; it isn't merged. A baseline that lists only Administrators removes Remote Desktop Users from every server it reaches, whatever the local group contains.
2. **Is the account in the Allow list?** Through any group, direct or nested: membership of Remote Desktop Users counts only if Remote Desktop Users is still in the effective list.
3. **Is the account in the Deny list?** Through any group. **Deny always wins**, even for administrators.

In the GPO's \`GptTmpl.inf\` the lists appear as SIDs: \`*S-1-5-32-544\` is Administrators and \`*S-1-5-32-555\` is Remote Desktop Users. On the server, \`gpresult /h report.html\` shows the winning GPO for each user right.

A refusal at this step shows on the client as "To sign in remotely, you need the right to sign in through Remote Desktop Services" and on the server as Security 4625, Logon Type 10, Status 0xC000015B. The fix belongs in the GPO that defines the right (then \`gpupdate /force\`), never in adding people to Administrators.
`,
    example: {
      problem: 'The GPO "Server Hardening", linked to the servers OU, contains:\n```\n[Privilege Rights]\nSeRemoteInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-555\nSeDenyRemoteInteractiveLogonRight = CORP\\Contractors\n```\nk.ng is a member of CORP\\Helpdesk, which is in app01\'s Remote Desktop Users group, and also of CORP\\Contractors. Can k.ng RDP to app01?',
      steps: [
        'Allow list (defined by the GPO, so it replaces the local one): S-1-5-32-544 Administrators and S-1-5-32-555 Remote Desktop Users.',
        'k.ng is in Helpdesk, Helpdesk is in Remote Desktop Users, so k.ng is in the Allow list.',
        'Deny list: CORP\\Contractors, and k.ng is a member.',
        'Deny wins over Allow, so the logon is refused after authentication: 4625, Logon Type 10, Status 0xC000015B.',
      ],
      answer: 'No. k.ng is allowed through Remote Desktop Users, but the Deny right for CORP\\Contractors wins. Remove k.ng from Contractors if that membership is wrong; the Deny entry is doing its job.',
    },
    drills: [
      {
        id: 'windows-rdp-user-rights-d1', kind: 'text', level: 'beginner', concepts: ['win.rdp', 'ad.gpo'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/operate'],
        prompt: 'A GptTmpl.inf line reads `SeRemoteInteractiveLogonRight = *S-1-5-32-555`. Which built-in group does that SID name?',
        accept: ['Remote Desktop Users', 'BUILTIN\\Remote Desktop Users'], placeholder: 'group name',
        explanation: 'S-1-5-32-555 is Remote Desktop Users; S-1-5-32-544 is Administrators.',
      },
      {
        id: 'windows-rdp-user-rights-d2', kind: 'single', level: 'beginner', concepts: ['win.rdp'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/config'],
        prompt: 'A user is in both **Administrators** and a group listed in **"Deny log on through Remote Desktop Services"**. Can they RDP to the server?',
        options: [
          { text: 'No: Deny always wins over Allow', correct: true },
          { text: 'Yes: Administrators always have the right', misconception: 'Administrators are in the default Allow list, but a Deny entry overrides any Allow, administrators included.' },
          { text: 'Yes, but only with mstsc /admin', misconception: '/admin connects to the administrative session; the same user rights are checked.' },
        ],
        explanation: 'A Deny entry overrides any Allow entry for the same logon type. That is why it is used to keep local or service accounts off RDP.',
      },
      {
        id: 'windows-rdp-user-rights-d3', kind: 'single', level: 'intermediate', concepts: ['win.rdp', 'ad.gpo'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/config'],
        prompt: 'CORP\\Helpdesk is in Remote Desktop Users and its members can RDP to app01 (a member server) but not to dc01, with no custom GPO for the right. Why?',
        options: [
          { text: 'On domain controllers the right is granted to Administrators only by default', correct: true },
          { text: 'Domain controllers do not run Remote Desktop Services', misconception: 'DCs can be administered over RDP; Administrators can log on. The difference is who holds the user right.' },
          { text: 'Helpdesk members need a different password for DCs', misconception: 'The password is the same domain password. The refusal comes after authentication, from the user right.' },
        ],
        explanation: 'Member servers allow Administrators and Remote Desktop Users; DCs allow Administrators only. Granting helpdesk RDP to DCs is a deliberate decision, normally not made.',
      },
      {
        id: 'windows-rdp-user-rights-d4', kind: 'multi', level: 'intermediate', concepts: ['win.rdp', 'ad.gpo'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/troubleshoot'],
        prompt: 'A new baseline GPO defines "Allow log on through Remote Desktop Services" as **Administrators** only, and CORP\\Helpdesk can no longer RDP to the servers. Which fixes are appropriate? Select all that apply.',
        options: [
          { text: 'Add Remote Desktop Users (or CORP\\Helpdesk) to the right in the baseline GPO, then gpupdate /force on a server and retest', correct: true },
          { text: 'Check with gpresult /h on a server that the baseline is the GPO winning that setting', correct: true },
          { text: 'Add CORP\\Helpdesk to the local Remote Desktop Users group on each server', misconception: 'The GPO\'s list replaces the local one and doesn\'t include Remote Desktop Users, so membership of that group no longer grants anything.' },
          { text: 'Add CORP\\Helpdesk to Administrators on the servers', misconception: 'It would work, but it gives helpdesk full control of every server to fix one missing right.' },
        ],
        explanation: 'Confirm which GPO owns the right, then fix the list there. A GPO-defined right replaces the local list, so local group changes don\'t help.',
      },
      {
        id: 'windows-rdp-user-rights-d5', kind: 'text', level: 'advanced', concepts: ['win.rdp'], learn: ['lesson/windows-rdp/skills', 'lesson/windows-rdp/troubleshoot'],
        prompt: 'Type the Status code that Security event 4625 shows when an authenticated user is refused because they lack the RDP logon right.',
        accept: ['0xC000015B', 'C000015B'], placeholder: '0x...',
        explanation: '0xC000015B: "The user has not been granted the requested logon type at this machine", logged with Logon Type 10.',
      },
    ],
  },
];
