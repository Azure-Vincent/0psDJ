import type { Skill } from '../types';

// Core skills of the Group Policy lesson. Lab: dc01 is the DC of ad.corp.lab (CORP), win01 a
// member server, OU=Servers,DC=ad,DC=corp,DC=lab, GPOs such as "Server Baseline" (a firewall
// rule allowing monitoring pings) and the Default Domain Policy.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'gpo-scope-from-dn',
    title: 'Read a computer\'s DN to work out which GPO links can reach it',
    why: 'Most "the policy never arrived" tickets are scope problems: the computer isn\'t under the container the GPO is linked to. Its distinguished name answers that in seconds.',
    teach: `
A GPO does nothing until it is **linked** to a site, the domain or an OU. A computer receives the GPOs linked to the containers **above it**, and its **distinguished name** (DN) lists exactly those containers.

1. **Read the DN right to left.** The \`DC=\` parts are the domain: \`DC=ad,DC=corp,DC=lab\` is ad.corp.lab. Each \`OU=\` to their left is one level deeper. The leftmost part, \`CN=\`, is the computer itself.
2. **List the containers whose links apply**: the domain, then every OU in the DN from the top down. (Local policy and the site apply as well.)
3. **Watch for CN=Computers.** \`CN=WIN01,CN=Computers,DC=ad,DC=corp,DC=lab\` puts the computer in the default **Computers container**, which is not an OU and cannot carry links. It receives domain-linked GPOs only. A computer joined without \`-OUPath\` lands there.
4. **Check the link itself.** A GPO linked to the right OU still doesn't apply if the link is **disabled**. (Block Inheritance and filtering come next, in the following skills.)

\`gpresult /r /scope computer\` prints the computer's DN at the top. To move a computer into scope: \`Move-ADObject -Identity "<its DN>" -TargetPath "OU=Servers,DC=ad,DC=corp,DC=lab"\`, or join it with \`Add-Computer -OUPath\` in the first place. Then \`gpupdate /force\` on the computer processes policy from its new place.

A GPO with no link above the computer doesn't appear in gpresult at all, neither applied nor filtered. That absence is the sign that you are looking at scope, not filtering.
`,
    example: {
      problem: 'These GPOs are linked in ad.corp.lab:\n```\nDC=ad,DC=corp,DC=lab                 Default Domain Policy, Corp Baseline\nOU=Servers,DC=ad,DC=corp,DC=lab      Server Baseline\nOU=Web,OU=Servers,DC=ad,DC=corp,DC=lab  IIS Hardening\nOU=Workstations,DC=ad,DC=corp,DC=lab Workstation Lockdown\n```\nThe computer\'s DN is `CN=WEB03,OU=Web,OU=Servers,DC=ad,DC=corp,DC=lab`. Which of these GPOs can reach it?',
      steps: [
        'Right to left: domain ad.corp.lab, then OU=Servers, then OU=Web, then the computer WEB03.',
        'Domain links reach every computer in the domain: Default Domain Policy and Corp Baseline.',
        'OU=Servers is above WEB03, so Server Baseline reaches it. OU=Web is its own OU, so IIS Hardening reaches it.',
        'OU=Workstations is not in WEB03\'s DN, so Workstation Lockdown does not.',
      ],
      answer: 'Default Domain Policy, Corp Baseline, Server Baseline and IIS Hardening. Workstation Lockdown is linked to a branch WEB03 isn\'t in.',
    },
    drills: [
      {
        id: 'gpo-scope-from-dn-d1', kind: 'text', level: 'beginner', concepts: ['ad.gpo'], learn: ['lesson/gpo/skills', 'lesson/gpo/internals'],
        prompt: 'A computer\'s DN is `CN=PC07,OU=Finance,OU=Staff,DC=ad,DC=corp,DC=lab`. Which DNS domain is it a member of?',
        accept: ['ad.corp.lab', 'ad.corp.lab.'], placeholder: 'domain',
        explanation: 'The DC= components, read left to right, give the domain name: ad.corp.lab.',
      },
      {
        id: 'gpo-scope-from-dn-d2', kind: 'multi', level: 'beginner', concepts: ['ad.gpo'], learn: ['lesson/gpo/skills', 'lesson/gpo/internals'],
        prompt: 'Default Domain Policy and Corp Baseline are linked to the domain; Server Baseline to OU=Servers. A new server\'s DN is `CN=WIN02,CN=Computers,DC=ad,DC=corp,DC=lab`. Which GPOs can reach it? Select all that apply.',
        options: [
          { text: 'Default Domain Policy', correct: true },
          { text: 'Corp Baseline', correct: true },
          { text: 'Server Baseline', misconception: 'WIN02 sits in CN=Computers, not in OU=Servers. A link on OU=Servers only reaches objects in that OU or below it.' },
        ],
        explanation: 'CN=Computers is a container, not an OU, so only domain-linked GPOs reach WIN02 until it is moved.',
      },
      {
        id: 'gpo-scope-from-dn-d3', kind: 'text', level: 'intermediate', concepts: ['ad.gpo'], learn: ['lesson/gpo/skills', 'lesson/gpo/operate'],
        prompt: 'Type the PowerShell command that moves WIN02 from `CN=Computers,DC=ad,DC=corp,DC=lab` into `OU=Servers,DC=ad,DC=corp,DC=lab`.',
        accept: [
          'Move-ADObject -Identity "CN=WIN02,CN=Computers,DC=ad,DC=corp,DC=lab" -TargetPath "OU=Servers,DC=ad,DC=corp,DC=lab"',
          /^move-adobject\s+(-identity\s+)?["']?cn=win02,cn=computers,dc=ad,dc=corp,dc=lab["']?\s+-targetpath\s+["']?ou=servers,dc=ad,dc=corp,dc=lab["']?$/i,
          /^move-adobject\s+-targetpath\s+["']?ou=servers,dc=ad,dc=corp,dc=lab["']?\s+-identity\s+["']?cn=win02,cn=computers,dc=ad,dc=corp,dc=lab["']?$/i,
        ],
        placeholder: 'command',
        explanation: '`Move-ADObject -Identity <DN> -TargetPath <OU DN>` moves the computer object. Run `gpupdate /force` on WIN02 afterwards to process policy from its new place.',
      },
      {
        id: 'gpo-scope-from-dn-d4', kind: 'single', level: 'intermediate', concepts: ['ad.gpo'], learn: ['lesson/gpo/skills', 'lesson/gpo/troubleshoot'],
        prompt: 'win01\'s DN is `CN=WIN01,OU=Servers,DC=ad,DC=corp,DC=lab`. Server Baseline is linked to OU=Servers, but `Get-GPInheritance` shows that link with **Enabled: False**. Nothing else links Server Baseline. Does it apply to win01, and what do you change?',
        options: [
          { text: 'No: a disabled link applies nothing, so enable the link', correct: true },
          { text: 'No: grant win01 GpoApply on the GPO', misconception: 'Permissions only matter for a GPO that an enabled link brings to the computer. The link is what is switched off.' },
          { text: 'Yes, because win01 is in the right OU', misconception: 'Being in the OU is not enough: the link itself must be enabled.' },
        ],
        explanation: 'Enable the link (`Set-GPLink -Name "Server Baseline" -Target "OU=Servers,DC=ad,DC=corp,DC=lab" -LinkEnabled Yes`), then `gpupdate /force` on win01.',
      },
      {
        id: 'gpo-scope-from-dn-d5', kind: 'text', level: 'advanced', concepts: ['ad.gpo'], learn: ['lesson/gpo/skills', 'lesson/gpo/internals'],
        prompt: 'To keep new servers out of CN=Computers, you join them straight into OU=Servers. Which parameter of `Add-Computer` sets the OU at join time?',
        accept: ['-OUPath', 'OUPath'], placeholder: 'parameter',
        explanation: '`Add-Computer -DomainName ad.corp.lab -OUPath "OU=Servers,DC=ad,DC=corp,DC=lab" ...` creates the computer object in the OU, so it is in scope from its first startup.',
      },
    ],
  },
  {
    id: 'gpo-precedence',
    title: 'Work out which GPO\'s value wins when several set the same thing',
    why: 'When two GPOs disagree, only one value lands on the computer. Predicting it from the links lets you fix the right GPO instead of editing several and hoping.',
    teach: `
Every GPO in scope is applied, in a fixed order, and **the one applied last wins** for any setting they both define.

1. **LSDOU order**: **L**ocal policy, then the **S**ite, then the **D**omain, then each **O**U from the top down to the computer's own OU. So the OU closest to the computer has the last word.
2. **Several links on one container**: **link order 1 has the highest precedence**. It is applied last within that container, so it wins over link order 2.
3. **Block Inheritance** on an OU drops every **non-enforced** link from the containers above it. Links on the OU itself (and below it) still apply.
4. **Enforced** on a link does two things: it passes through Block Inheritance, and its settings win over conflicting settings from links below it.

A method that always works: list the GPOs that reach the computer, remove the ones blocked, then sort from lowest to highest precedence (local, site, domain, parent OU, child OU, with enforced links moved to the end). The last GPO that sets the value wins.

On the DC, \`Get-GPInheritance -Target "OU=Servers,DC=ad,DC=corp,DC=lab"\` shows the links reaching that OU with **the highest precedence first**, and whether the OU blocks inheritance. On the member, gpresult lists the applied GPOs in the same order.
`,
    example: {
      problem: 'Three GPOs set the screen-lock timeout:\n```\nDomain                         Corp Baseline   15 minutes\nOU=Staff                       Staff Policy    10 minutes\nOU=Sales,OU=Staff              Sales Policy     5 minutes\n```\nA PC is in OU=Sales,OU=Staff. Which timeout does it get? And what changes if the Corp Baseline link is set to Enforced?',
      steps: [
        'All three reach the PC: the domain, OU=Staff and OU=Sales are all above it.',
        'Order applied: Corp Baseline (domain), then Staff Policy (parent OU), then Sales Policy (child OU).',
        'The last one applied wins: Sales Policy, **5 minutes**.',
        'With Corp Baseline enforced, its settings win over the links below it, so the PC gets **15 minutes**.',
      ],
      answer: '5 minutes from Sales Policy, the closest OU. If Corp Baseline\'s link is enforced, 15 minutes.',
    },
    drills: [
      {
        id: 'gpo-precedence-d1', kind: 'text', level: 'beginner', concepts: ['ad.gpo'], learn: ['lesson/gpo/skills', 'lesson/gpo/internals'],
        prompt: 'A domain-linked GPO sets a value to **30**; a GPO linked to OU=Servers sets the same value to **20**. Nothing is enforced or blocked. win01 is in OU=Servers. Which value does win01 get?',
        accept: ['20'], placeholder: 'value',
        explanation: 'The OU is applied after the domain, and the last one applied wins: 20.',
      },
      {
        id: 'gpo-precedence-d2', kind: 'single', level: 'intermediate', concepts: ['ad.gpo'], learn: ['lesson/gpo/skills', 'lesson/gpo/internals'],
        prompt: 'OU=Servers has two links: **link order 1** "Server Baseline" enables a setting, **link order 2** "Legacy Servers" disables it. Which value do the servers get?',
        options: [
          { text: 'Enabled, from Server Baseline: link order 1 has the highest precedence', correct: true },
          { text: 'Disabled, from Legacy Servers: the higher link order number is applied later and wins', misconception: 'It is the other way round: link order 1 is processed last within the container and has the highest precedence.' },
          { text: 'Neither: conflicting GPOs on one OU cancel each other out', misconception: 'Conflicts never cancel. Precedence always picks one value.' },
        ],
        explanation: 'Within one container, link order 1 wins. Reorder the links (or remove the setting from one GPO) to change the result.',
      },
      {
        id: 'gpo-precedence-d3', kind: 'multi', level: 'intermediate', concepts: ['ad.gpo'], learn: ['lesson/gpo/skills', 'lesson/gpo/internals'],
        prompt: 'OU=Lab has **Block Inheritance** and its own link "Lab Settings". The domain has "Default Domain Policy" (normal link) and "Corp Security Baseline" (enforced link). Which GPOs apply to computers in OU=Lab? Select all that apply.',
        options: [
          { text: 'Lab Settings', correct: true },
          { text: 'Corp Security Baseline', correct: true },
          { text: 'Default Domain Policy', misconception: 'It is a normal (non-enforced) link from above, which Block Inheritance drops.' },
        ],
        explanation: 'Block Inheritance removes non-enforced links from above; enforced links pass through it, and the OU\'s own links always apply.',
      },
      {
        id: 'gpo-precedence-d4', kind: 'single', level: 'advanced', concepts: ['ad.gpo'], learn: ['lesson/gpo/skills', 'lesson/gpo/internals'],
        prompt: 'The domain-linked "Corp Baseline" is **enforced** and sets the screen lock to 10 minutes. "Kiosk Policy" on OU=Kiosks sets it to 60 minutes. Which value do the kiosks get?',
        options: [
          { text: '10 minutes: an enforced link wins over conflicting settings from links below it', correct: true },
          { text: '60 minutes: the closest OU always wins', misconception: 'That is the rule for non-enforced links. Enforced is the exception: it wins over everything below it.' },
          { text: '60 minutes, but only if OU=Kiosks blocks inheritance', misconception: 'Block Inheritance doesn\'t stop enforced links, so it changes nothing here.' },
        ],
        explanation: 'Enforced exists so that a baseline cannot be overridden by OU owners. If the kiosks really need 60 minutes, change the baseline or its scope.',
      },
      {
        id: 'gpo-precedence-d5', kind: 'text', level: 'advanced', concepts: ['ad.gpo'], learn: ['lesson/gpo/skills', 'lesson/gpo/operate'],
        prompt: 'On dc01, type the command that lists the GPO links reaching `OU=Servers,DC=ad,DC=corp,DC=lab`, highest precedence first, including whether the OU blocks inheritance.',
        accept: ['Get-GPInheritance -Target "OU=Servers,DC=ad,DC=corp,DC=lab"', /^get-gpinheritance\s+(-target\s+)?["']?ou=servers,dc=ad,dc=corp,dc=lab["']?$/i],
        placeholder: 'command',
        explanation: '`Get-GPInheritance` shows GpoLinks (on the OU), InheritedGpoLinks (everything that reaches it, in precedence order) and GpoInheritanceBlocked.',
      },
    ],
  },
  {
    id: 'gpo-security-filtering',
    title: 'Target a GPO at a group with security filtering, and make the change take effect',
    why: 'Filtering is how one GPO reaches only some computers in an OU. Done wrong, it either applies to nobody or breaks the GPO for everyone, and a correct change still waits for the computer\'s next ticket.',
    teach: `
A GPO in scope applies to a computer only if the computer has **Read and Apply** on it (the permission level **GpoApply**) through any of its groups.

1. **The default**: Authenticated Users has GpoApply, so every computer in scope applies the GPO.
2. **To target one group**: give that group **GpoApply**, then lower Authenticated Users to **GpoRead**. Don't remove Authenticated Users: since MS16-072 computers must be able to **read** every GPO, and one they can't read shows as "Inaccessible".
3. **Check it**: \`Get-GPPermission -Name "Server Baseline" -All\` lists every trustee and its level. \`Set-GPPermission -Name "..." -TargetName "Baseline Servers" -TargetType Group -PermissionLevel GpoApply\` grants it.
4. **Make membership changes count.** The computer evaluates filtering with the groups in its **Kerberos ticket**, which it gets at **startup**. After you add a computer to a filtering group, gpupdate alone keeps using the old groups and gpresult keeps saying "Denied (Security)". Either restart the computer, or purge the computer account's tickets with \`klist -li 0x3e7 purge\` (0x3e7 is the SYSTEM logon session) and then run \`gpupdate /force\`.

How to read the result: gpresult's security group list for the computer shows the groups **as of its last ticket**. If the filtering group is missing there but present in AD (\`Get-ADGroupMember\`), it is the ticket, not the permissions.
`,
    example: {
      problem: '"Server Baseline" is linked to OU=Servers and should only reach the members of the group Baseline Servers. `Get-GPPermission -Name "Server Baseline" -All` shows the defaults: **Authenticated Users** with **GpoApply**, plus edit rights for the administrators. What do you change?',
      steps: [
        'Right now Authenticated Users has GpoApply, so every computer in OU=Servers applies the GPO.',
        'Grant the target group Apply: `Set-GPPermission -Name "Server Baseline" -TargetName "Baseline Servers" -TargetType Group -PermissionLevel GpoApply`.',
        'Lower Authenticated Users to Read (not remove it): `Set-GPPermission -Name "Server Baseline" -TargetName "Authenticated Users" -TargetType Group -PermissionLevel GpoRead -Replace`.',
        'Computers newly added to Baseline Servers need a new ticket: restart them, or `klist -li 0x3e7 purge` then `gpupdate /force`.',
        'Check on a member and a non-member with `gpresult /r /scope computer`: applied on one, "Denied (Security)" on the other.',
      ],
      answer: 'Give Baseline Servers GpoApply, lower Authenticated Users to GpoRead, then give member computers a fresh ticket and confirm with gpresult.',
    },
    drills: [
      {
        id: 'gpo-security-filtering-d1', kind: 'single', level: 'beginner', concepts: ['ad.gpo'], learn: ['lesson/gpo/skills', 'lesson/gpo/internals'],
        prompt: 'A GPO in scope of WIN03 has these permissions: Authenticated Users **GpoRead**, Baseline Servers **GpoApply**. WIN03$ is not in Baseline Servers. What does gpresult on WIN03 show for it?',
        options: [
          { text: 'Filtered out: Denied (Security)', correct: true },
          { text: 'Filtered out: Inaccessible', misconception: 'WIN03 can read the GPO through Authenticated Users. Inaccessible means no Read at all.' },
          { text: 'Applied', misconception: 'Read alone is not enough. Applying needs Apply, which only Baseline Servers has.' },
          { text: 'Not listed at all', misconception: 'The GPO is in scope, so gpresult lists it, under the filtered GPOs with the reason.' },
        ],
        explanation: 'WIN03 can read the GPO but has no Apply through any of its groups: "Denied (Security)". That is the intended result for a non-member.',
      },
      {
        id: 'gpo-security-filtering-d2', kind: 'text', level: 'intermediate', concepts: ['ad.gpo', 'ad.kerberos'], learn: ['lesson/gpo/skills', 'lesson/gpo/internals'],
        prompt: 'WIN01$ was added to a filtering group a few minutes ago. Without restarting win01, type the command that discards the **computer account\'s** Kerberos tickets so the next gpupdate gets a ticket with the new group.',
        accept: ['klist -li 0x3e7 purge', /^klist(\.exe)?\s+(-lh\s+0\s+)?-li\s+0x3e7\s+purge$/i],
        placeholder: 'command',
        explanation: '0x3e7 is the logon session of SYSTEM, which holds the computer account\'s tickets. After the purge, `gpupdate /force` requests a new ticket that includes the new group.',
      },
      {
        id: 'gpo-security-filtering-d3', kind: 'text', level: 'intermediate', concepts: ['ad.gpo'], learn: ['lesson/gpo/skills', 'lesson/gpo/operate'],
        prompt: 'Type the command that gives the group **Web Servers** the Apply permission on the GPO **IIS Hardening**.',
        accept: [
          'Set-GPPermission -Name "IIS Hardening" -TargetName "Web Servers" -TargetType Group -PermissionLevel GpoApply',
          /^set-gppermission(?=.*\s-name\s+["']iis hardening["'](\s|$))(?=.*\s-targetname\s+["']web servers["'](\s|$))(?=.*\s-targettype\s+group(\s|$))(?=.*\s-permissionlevel\s+gpoapply(\s|$))(\s+-[a-z]+\s+("[^"]*"|'[^']*'|[^\s"']+)){4}$/i,
        ],
        placeholder: 'command',
        explanation: '`Set-GPPermission` with -PermissionLevel GpoApply grants Read and Apply. Remember to lower Authenticated Users to GpoRead if the GPO should reach only this group.',
      },
      {
        id: 'gpo-security-filtering-d4', kind: 'order', level: 'advanced', concepts: ['ad.gpo', 'ad.kerberos'], learn: ['lesson/gpo/skills', 'lesson/gpo/operate'],
        prompt: 'Put the steps of filtering an existing, linked GPO to the group Baseline Servers in a safe order.',
        items: ['Add the target computers to Baseline Servers and give the group GpoApply on the GPO', 'Restart the target computers (or purge their tickets) so their tickets carry the group', 'Lower Authenticated Users from GpoApply to GpoRead', 'Check gpresult /r on a member and on a non-member'],
        explanation: 'The targets must hold Apply through the group, in their tickets, before you take Apply away from Authenticated Users. Otherwise they lose the GPO in between, and its settings are removed at their next refresh. Then verify both sides.',
      },
      {
        id: 'gpo-security-filtering-d5', kind: 'single', level: 'advanced', concepts: ['ad.gpo', 'ad.kerberos'], learn: ['lesson/gpo/skills', 'lesson/gpo/troubleshoot'],
        prompt: 'gpresult on win01 says "Denied (Security)" for Server Baseline. `Get-ADGroupMember "Baseline Servers"` lists WIN01$, and Get-GPPermission shows Baseline Servers with GpoApply. gpresult\'s list of win01\'s security groups does **not** include Baseline Servers. What is the cause?',
        options: [
          { text: 'win01\'s ticket predates the membership: it needs a restart or a ticket purge', correct: true },
          { text: 'The GPO permissions are wrong', misconception: 'Get-GPPermission shows the group has GpoApply. The permissions are right; win01 doesn\'t present the group yet.' },
          { text: 'win01 is in the wrong OU', misconception: 'Then gpresult wouldn\'t list the GPO at all. "Denied (Security)" means it is in scope.' },
        ],
        explanation: 'The group is in AD but not in win01\'s token. The token comes from the Kerberos ticket obtained at startup.',
      },
    ],
  },
  {
    id: 'gpo-processing-errors',
    title: 'Map a Group Policy processing error to the dependency that failed',
    why: 'When gpupdate itself fails, no GPO applies or changes, whatever its links and permissions. The event ID tells you whether to look at DNS, Kerberos, the secure channel or SYSVOL.',
    teach: `
Each processing run goes through the same steps, and each step depends on a different service:

1. **Find a DC**: DNS SRV records (\`_ldap._tcp.dc._msdcs.ad.corp.lab\`) and the network. Failure: event **1129**, "lack of network connectivity to a domain controller".
2. **Get a Kerberos ticket** for LDAP on the DC: the KDC on port 88. Failure: event **1055**, "Windows could not resolve the computer name".
3. **Bind to LDAP as the computer** (WIN01$) and read the links and GPO containers. Failure: event **1006**, "LDAP Bind function call failed": a broken secure channel or clock skew.
4. **Read each GPO's files from SYSVOL** (\`\\\\ad.corp.lab\\SYSVOL\\ad.corp.lab\\Policies\\{GUID}\\gpt.ini\`, Registry.pol) over **SMB, TCP 445**. Failure: event **1058**, "Windows attempted to read the file ... gpt.ini ... and was not successful": 445 blocked, SYSVOL not replicated to that DC, or DNS for the domain name.
5. **Apply** the settings through each client-side extension.

Read the error top-down: a step can only fail if the ones before it worked. A 1058 proves the DC was found and the computer authenticated; only the file read failed. That's why domain logons can work while policy fails: a logon doesn't need SYSVOL over SMB.

Two outcomes to keep apart:
- **Processing fails**: the settings from the last successful run **stay** in place.
- **A GPO stops applying** (unlinked, filtered, computer moved out of scope): its registry policies and firewall rules are **removed** at the next successful run.
`,
    example: {
      problem: 'On win01:\n```\nC:\\> gpupdate /force\nUpdating policy...\nComputer policy could not be updated successfully. The following errors were encountered:\nThe processing of Group Policy failed. Windows attempted to read the file \\\\ad.corp.lab\\sysvol\\ad.corp.lab\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}\\gpt.ini from a domain controller and was not successful. ...\nPS C:\\> Test-NetConnection dc01.ad.corp.lab -Port 445 | Select-Object TcpTestSucceeded\nTcpTestSucceeded : False\n```',
      steps: [
        'The message is event 1058: reading gpt.ini from SYSVOL failed.',
        'So the earlier steps worked: DC found (no 1129), Kerberos ticket (no 1055), LDAP bind (no 1006).',
        'Test-NetConnection shows TCP 445 to dc01 doesn\'t connect, so SMB is blocked between win01 and dc01.',
        'On dc01, check the inbound rule "File and Printer Sharing (SMB-In)" and any firewall on the path; re-enable SMB from the member networks.',
        'Run `gpupdate /force` again: "Computer Policy update has completed successfully."',
      ],
      answer: 'Event 1058 with TCP 445 failing: SMB to dc01 is blocked, so SYSVOL can\'t be read. Allow SMB-In on dc01 and reprocess.',
    },
    drills: [
      {
        id: 'gpo-processing-errors-d1', kind: 'text', level: 'beginner', concepts: ['ad.gpo', 'fw.path'], learn: ['lesson/gpo/skills', 'lesson/gpo/internals'],
        prompt: 'gpupdate fails with event 1058 for a gpt.ini file. Which TCP port on the DC do you test first?',
        accept: ['445', 'tcp 445', '445/tcp'], placeholder: 'port',
        explanation: 'SYSVOL is an SMB share, read over TCP 445. `Test-NetConnection dc01 -Port 445` shows whether it connects.',
      },
      {
        id: 'gpo-processing-errors-d2', kind: 'single', level: 'beginner', concepts: ['ad.gpo', 'ad.dns'], learn: ['lesson/gpo/skills', 'lesson/gpo/troubleshoot'],
        prompt: 'gpupdate on win01 fails with "The processing of Group Policy failed because of lack of network connectivity to a domain controller" (event 1129). What do you check?',
        options: [
          { text: 'win01\'s DNS servers, the DC SRV records and the network path to the DC', correct: true },
          { text: 'The GPO\'s security filtering', misconception: 'Filtering is evaluated only after a DC is found. 1129 means no DC was found or reached.' },
          { text: 'Whether TCP 445 is open on dc01', misconception: 'SMB comes later, when reading SYSVOL. That failure is event 1058.' },
          { text: 'The link order on OU=Servers', misconception: 'Links are read from the DC. With no DC there is nothing to read yet.' },
        ],
        explanation: '1129 is the first step: DC location. `nltest /dsgetdc:ad.corp.lab` and `Get-DnsClientServerAddress` are the first checks.',
      },
      {
        id: 'gpo-processing-errors-d3', kind: 'single', level: 'intermediate', concepts: ['ad.gpo', 'ad.kerberos'], learn: ['lesson/gpo/skills', 'lesson/gpo/troubleshoot'],
        prompt: 'gpupdate fails with "The processing of Group Policy failed. Windows could not resolve the computer name." (event 1055). DNS resolves dc01 correctly. What is the likely cause?',
        options: [
          { text: 'win01 can\'t get a Kerberos ticket: the KDC on dc01 (port 88, service Kdc) isn\'t reachable', correct: true },
          { text: 'A DNS record for win01 is missing', misconception: 'Despite the wording, 1055 is not about win01\'s own DNS record: win01 could not look up its own account on the DC, typically because it could not get a Kerberos ticket.' },
          { text: 'SYSVOL is not replicated', misconception: 'SYSVOL is read after the LDAP step. A SYSVOL problem shows as 1058.' },
        ],
        explanation: 'Test `Test-NetConnection dc01 -Port 88` and the Kdc service on dc01; `klist -li 0x3e7 get krbtgt` tests a ticket for the computer.',
      },
      {
        id: 'gpo-processing-errors-d4', kind: 'single', level: 'intermediate', concepts: ['ad.gpo', 'ad.kerberos'], learn: ['lesson/gpo/skills', 'lesson/gpo/troubleshoot'],
        prompt: 'win01 was restored from an old VM snapshot. gpupdate fails with event **1006** ("LDAP Bind function call failed"). Which check fits best?',
        options: [
          { text: 'Test-ComputerSecureChannel: the restored machine password probably no longer matches AD', correct: true },
          { text: 'Test-NetConnection dc01 -Port 445', misconception: 'SMB is used later, to read SYSVOL. 1006 fails at the LDAP bind before that.' },
          { text: 'Get-GPPermission on the failing GPO', misconception: 'Permissions are read after the bind. The computer can\'t even authenticate to LDAP.' },
        ],
        explanation: '1006 means the computer account can\'t bind: a broken secure channel (typical after a snapshot restore) or clock skew. Repair with `Test-ComputerSecureChannel -Repair`, check time, then gpupdate again.',
      },
      {
        id: 'gpo-processing-errors-d5', kind: 'multi', level: 'advanced', concepts: ['ad.gpo', 'fw.path'], learn: ['lesson/gpo/skills', 'lesson/gpo/troubleshoot'],
        prompt: 'Domain logons on win01 work, but `gpupdate /force` fails with event **1058**. Which causes are possible? Select all that apply.',
        options: [
          { text: 'The SMB-In firewall rule on dc01 is disabled', correct: true },
          { text: 'The GPO folder has not been replicated to the DC that win01 asked', correct: true },
          { text: 'The GPO is filtered by security for win01', misconception: 'Filtering shows in gpresult as "Denied (Security)". It never makes reading gpt.ini fail.' },
          { text: 'win01 is in CN=Computers', misconception: 'A scope problem leaves the GPO out of the list; nothing tries to read its files.' },
        ],
        explanation: '1058 is the SYSVOL read: SMB 445 to the DC, or the files missing on that DC because SYSVOL replication is behind.',
      },
    ],
  },
  {
    id: 'gpo-read-gpresult',
    title: 'Read gpresult to place a missing setting on scope, filtering or precedence',
    why: 'gpresult is the one report that shows a computer\'s side of Group Policy. Each part of it points at a different fix, so reading it correctly saves you from changing the wrong thing.',
    teach: `
\`gpresult /r /scope computer\` (on the member, elevated) prints the computer half of the resultant set of policy. Read it in this order:

1. **The computer's DN** (the line under COMPUTER SETTINGS): where it sits, so which links can reach it.
2. **"Group Policy was applied from"**: the DC that served this run. If clients disagree, compare their DCs.
3. **"Applied Group Policy Objects"**: the GPOs that applied, **highest precedence first**. If two of them set the same value, the one higher in this list wins.
4. **"The following GPOs were not applied because they were filtered out"**, each with a reason:
- **Denied (Security)**: in scope, but no Apply for the computer's groups.
- **Inaccessible**: the computer can't even read the GPO (Authenticated Users or Domain Computers lost GpoRead).
- **Disabled (GPO)**: the GPO's computer settings are disabled in its status.
- **Not Applied (Empty)**: the GPO has no Computer Configuration settings, for example because the setting was put under User Configuration.
5. **"The computer is a part of the following security groups"**: the groups from its current ticket (as of its last startup).

A GPO you expect that appears **nowhere** in the report is out of **scope**: the computer is in none of the containers it is linked to, or Block Inheritance drops the link. Check the state of the link too, with Get-GPInheritance.

Then check that the setting really landed: \`Get-NetFirewallRule -PolicyStore RSOP\` lists firewall rules delivered by policy, and registry policies appear under \`HKLM\\SOFTWARE\\Policies\`. \`gpresult /h report.html\` shows, per setting, which GPO won.
`,
    example: {
      problem: 'An admin created "Monitoring Rules" with a firewall rule, linked it to OU=Servers and ran gpupdate on win01, but no rule arrived. gpresult shows:\n```\nCOMPUTER SETTINGS\n------------------\n    CN=WIN01,OU=Servers,DC=ad,DC=corp,DC=lab\n    Group Policy was applied from:      dc01.ad.corp.lab\n\n    Applied Group Policy Objects\n    -----------------------------\n        Server Baseline\n        Default Domain Policy\n\n    The following GPOs were not applied because they were filtered out\n    -------------------------------------------------------------------\n        Monitoring Rules\n            Filtering:  Not Applied (Empty)\n```',
      steps: [
        'The DN shows win01 in OU=Servers, and Monitoring Rules is listed, so it is in scope.',
        'It is filtered out with "Not Applied (Empty)": security filtering is not the problem.',
        'Empty means the GPO has no Computer Configuration settings. The rule was most likely created somewhere else (in another GPO, or locally on dc01) instead of in this GPO\'s policy store.',
        'Add the rule to the GPO itself: `New-NetFirewallRule -PolicyStore "ad.corp.lab\\Monitoring Rules" ...`, then `gpupdate /force` and `Get-NetFirewallRule -PolicyStore RSOP` on win01.',
      ],
      answer: 'The GPO is in scope and allowed, but empty for computers. Put the firewall rule into the GPO\'s own policy store and reprocess.',
    },
    drills: [
      {
        id: 'gpo-read-gpresult-d1', kind: 'text', level: 'beginner', concepts: ['ad.gpo'], learn: ['lesson/gpo/skills', 'lesson/gpo/operate'],
        prompt: 'Type the gpresult command that shows only the computer part of the summary report.',
        accept: ['gpresult /r /scope computer', /^gpresult(\.exe)?\s+(\/r\s+\/scope[:\s]computer|\/scope[:\s]computer\s+\/r)$/i],
        placeholder: 'command',
        explanation: '`/r` prints the summary, `/scope computer` limits it to Computer Configuration. Run it elevated; `/h report.html` gives the per-setting detail.',
      },
      {
        id: 'gpo-read-gpresult-d2', kind: 'single', level: 'beginner', concepts: ['ad.gpo'], learn: ['lesson/gpo/skills', 'lesson/gpo/troubleshoot'],
        prompt: 'A GPO is filtered out with **Disabled (GPO)**. What does that mean?',
        options: [
          { text: 'The GPO\'s computer settings are disabled in its status, so no computer applies them', correct: true },
          { text: 'The link to the OU is disabled', misconception: '"Disabled (GPO)" is about the GPO\'s own status, which affects every link. A disabled link is a property of one link, not of the GPO.' },
          { text: 'The computer lacks Apply permission', misconception: 'That is "Denied (Security)".' },
        ],
        explanation: 'GpoStatus (Get-GPO) can disable the computer or user half. Disabling the computer half removes its settings from every member.',
      },
      {
        id: 'gpo-read-gpresult-d3', kind: 'single', level: 'intermediate', concepts: ['ad.gpo'], learn: ['lesson/gpo/skills', 'lesson/gpo/troubleshoot'],
        prompt: 'You expect "Server Baseline" on win01, but gpresult lists it neither under applied nor under filtered out. Where is the problem?',
        options: [
          { text: 'Scope: win01 is not under an OU the GPO is linked to, or Block Inheritance removes the link', correct: true },
          { text: 'Security filtering', misconception: 'A GPO excluded by filtering is still listed, under "filtered out" with its reason.' },
          { text: 'SYSVOL replication', misconception: 'A SYSVOL failure makes processing fail with event 1058, not one GPO silently missing.' },
        ],
        explanation: 'Only GPOs in scope reach the report. Compare win01\'s DN with the link, and run Get-GPInheritance on its OU.',
      },
      {
        id: 'gpo-read-gpresult-d4', kind: 'single', level: 'intermediate', concepts: ['ad.gpo'], learn: ['lesson/gpo/skills', 'lesson/gpo/internals'],
        prompt: 'gpresult lists Applied Group Policy Objects as **Legacy Servers**, **Server Baseline**, **Default Domain Policy** (in that order). Legacy Servers and Server Baseline set the same registry policy to different values. Which value is in effect?',
        options: [
          { text: 'Legacy Servers\' value: the list shows the highest precedence first', correct: true },
          { text: 'Server Baseline\'s value: it is the baseline', misconception: 'Names carry no weight. Precedence comes from the links, and the list order shows it.' },
          { text: 'Default Domain Policy\'s value: the domain GPO always wins', misconception: 'Domain GPOs are applied before OU GPOs and lose conflicts with them, unless enforced.' },
        ],
        explanation: 'gpresult lists applied GPOs from highest to lowest precedence. `gpresult /h` confirms the winning GPO for that one setting.',
      },
      {
        id: 'gpo-read-gpresult-d5', kind: 'text', level: 'advanced', concepts: ['ad.gpo', 'win.firewall'], learn: ['lesson/gpo/skills', 'lesson/gpo/operate'],
        prompt: 'gpresult says Server Baseline applied. Type the PowerShell command on win01 that lists the firewall rules delivered by Group Policy, to prove the rule landed.',
        accept: ['Get-NetFirewallRule -PolicyStore RSOP', /^get-netfirewallrule\s+-policystore\s+["']?rsop["']?$/i],
        placeholder: 'command',
        explanation: 'The RSOP store holds the rules that came from GPOs, with their source GPO. A rule present there is in effect on win01.',
      },
    ],
  },
];
