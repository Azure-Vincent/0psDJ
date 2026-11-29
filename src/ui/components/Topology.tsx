import { useState } from 'react';
import type { GuidedLab, LabTopology, TopoNetwork } from '../../engine/labs/types';

// Static topology of the lab (addresses and roles only: it never reveals
// runtime state, so it cannot give away a troubleshooting answer).
//
// Two views: the whole network (FullTopology, used by tickets), and a lab view
// that draws only the machines one lab involves (LabTopologyView), generated
// from the catalogue below.

interface TopoHost { network: TopoNetwork | 'switch'; lines: string[] }

/** Every machine of the standard lab network: where it sits and what it is. */
export const CATALOG: Record<string, TopoHost> = {
  ws01: { network: 'office', lines: ['10.0.10.25', 'static (alice)'] },
  ws02: { network: 'office', lines: ['DHCP client', 'laptop (dana)'] },
  ns1: { network: 'office', lines: ['10.0.10.53', 'BIND + dhcpd'] },
  ext01: { network: 'internet', lines: ['203.0.113.80', 'nginx :80, :443'] },
  srv01: { network: 'servers', lines: ['10.0.20.10', 'sshd :22, nginx :80 :443'] },
  win01: { network: 'servers', lines: ['10.0.20.30', 'Windows Server 2022', 'IIS, RDP, SMB, WinRM'] },
  dc01: { network: 'servers', lines: ['10.0.20.5', 'AD DS + DNS, LDAPS :636', 'ad.corp.lab (CORP)'] },
  fw01: { network: 'servers', lines: ['pfSense 2.7.2', 'WAN vtnet0 203.0.113.10', 'LAN vtnet1 10.0.20.254', 'DMZ vtnet2 172.16.50.1'] },
  dock01: { network: 'servers', lines: ['10.0.20.40', 'Docker Engine 26'] },
  log01: { network: 'servers', lines: ['10.0.20.50', 'rsyslog: TCP/UDP 514'] },
  fs01: { network: 'servers', lines: ['10.0.20.60', 'NFS 2049, Samba 445'] },
  mail01: { network: 'servers', lines: ['10.0.20.25', 'Postfix 25/587, Dovecot 993'] },
  db01: { network: 'servers', lines: ['10.0.20.35', 'PostgreSQL 15 :5432'] },
  bak01: { network: 'servers', lines: ['10.0.20.45', 'restic repositories (SFTP :22)'] },
  mon01: { network: 'servers', lines: ['10.0.20.55', 'Prometheus :9090, Alertmanager'] },
  rad01: { network: 'servers', lines: ['10.0.20.65', 'FreeRADIUS UDP 1812'] },
  kube01: { network: 'servers', lines: ['10.0.20.90', 'k3s server + worker'] },
  kube02: { network: 'servers', lines: ['10.0.20.91', 'k3s agent (worker)'] },
  dev01: { network: 'dev', lines: ['10.0.30.25', 'IPv6 SLAAC'] },
  dev02: { network: 'dev', lines: ['DHCP via relay', 'DHCPv6 from rtr01'] },
  dmz01: { network: 'dmz', lines: ['172.16.50.10', 'nginx :80 (portal)'] },
  sw01: { network: 'switch', lines: ['VLAN-aware Linux bridge', 'access ports VLAN 10/20/30', 'trunk swp7 to rtr01 eth3'] },
};

const NETWORKS: { id: TopoNetwork; label: string; color: string; rtr: string }[] = [
  { id: 'internet', label: 'Internet · 203.0.113.0/24', color: 'var(--warn)', rtr: 'eth2 203.0.113.2 (NAT)' },
  { id: 'office', label: 'VLAN 10 office · 10.0.10.0/24', color: 'var(--accent)', rtr: 'eth0 10.0.10.1' },
  { id: 'servers', label: 'VLAN 20 servers · 10.0.20.0/24', color: 'var(--ok)', rtr: 'eth1 10.0.20.1' },
  { id: 'dev', label: 'VLAN 30 dev · 10.0.30.0/24', color: 'var(--lane)', rtr: 'eth3.30 10.0.30.1' },
  { id: 'dmz', label: 'DMZ · 172.16.50.0/24 (behind fw01)', color: 'var(--c-orange)', rtr: '' },
];

/** The view a lab asks for: its own `topology`, or the systems and terminals of an integrated lab. */
export function labTopology(lab: GuidedLab): LabTopology | undefined {
  if (lab.topology) return lab.topology;
  if (!lab.integrated) return undefined;
  // The systems the lab describes, plus any machine it gives a terminal on.
  return { hosts: [...new Set([...lab.integrated.systems.map((s) => s.host), ...lab.terminals.map((t) => t.hostId)])] };
}

const W = 340;
const SPINE = 332; // x of the router's line down the right edge
const BOX_X = 26;
const BOX_W = 286;
const boxH = (lines: string[]) => 22 + lines.length * 14;

/** Only the machines one lab involves, grouped by network, with the router that joins them. */
function LabTopologyView({ view }: { view: LabTopology }) {
  const added = new Map((view.added ?? []).map((a) => [a.id, a] as const));
  const info = (id: string): TopoHost | undefined => added.get(id) ?? CATALOG[id];
  const ids = [...new Set([...view.hosts, ...added.keys()])].filter((id) => id !== 'rtr01' && info(id));
  const inNet = (n: TopoNetwork | 'switch') => ids.filter((id) => info(id)!.network === n);
  // The DMZ is only reachable through fw01.
  if (inNet('dmz').length && !ids.includes('fw01')) ids.push('fw01');
  const present = NETWORKS.filter((n) => inNet(n.id).length);
  const routed = present.filter((n) => n.id !== 'dmz');
  const router = view.hosts.includes('rtr01') || routed.length > 1;
  const focus = new Set([...(view.focus ?? []), ...added.keys()]);

  const out: JSX.Element[] = [];
  const busY: number[] = [];
  let y = 4;
  let rtrY = 0;
  const hostBox = (id: string, lines: string[], color: string, top: number) => {
    const h = boxH(lines);
    const hot = focus.has(id);
    out.push(
      <g key={id}>
        <path d={`M12 ${top + h / 2} H${BOX_X}`} fill="none" stroke={color} />
        <rect x={BOX_X} y={top} width={BOX_W} height={h} rx={6} fill="var(--panel-2)" stroke={hot ? 'var(--accent)' : 'var(--border)'} strokeWidth={hot ? 2 : 1} />
        <text x={BOX_X + 8} y={top + 16} fontWeight={700} fontSize={12} style={{ fill: 'var(--text)' }}>{id}</text>
        {hot && <text x={BOX_X + BOX_W - 8} y={top + 15} textAnchor="end" fontSize={9.5} fontWeight={700} style={{ fill: 'var(--accent)' }}>{added.has(id) ? 'NEW IN THIS LAB' : 'THIS LAB'}</text>}
        {lines.map((l, i) => <text key={i} x={BOX_X + 8} y={top + 31 + i * 14} className="mono" style={{ fill: 'var(--muted)', fontSize: 9.5 }}>{l}</text>)}
      </g>,
    );
    return h;
  };
  const routerBox = () => {
    const lines = [...routed.map((n) => n.rtr), 'routes between these networks'];
    rtrY = y + boxH(lines) / 2;
    const h = boxH(lines);
    const hot = focus.has('rtr01');
    out.push(
      <g key="rtr01">
        <path d={`M${BOX_X + BOX_W} ${rtrY} H${SPINE}`} fill="none" stroke="var(--muted)" strokeWidth={2} />
        <rect x={BOX_X} y={y} width={BOX_W} height={h} rx={6} fill="var(--panel-2)" stroke={hot ? 'var(--accent)' : 'var(--border)'} strokeWidth={hot ? 2 : 1} />
        <text x={BOX_X + 8} y={y + 16} fontWeight={700} fontSize={12} style={{ fill: 'var(--text)' }}>rtr01 (router)</text>
        {hot && <text x={BOX_X + BOX_W - 8} y={y + 15} textAnchor="end" fontSize={9.5} fontWeight={700} style={{ fill: 'var(--accent)' }}>THIS LAB</text>}
        {lines.map((l, i) => <text key={i} x={BOX_X + 8} y={y + 31 + i * 14} className="mono" style={{ fill: 'var(--muted)', fontSize: 9.5 }}>{l}</text>)}
      </g>,
    );
    y += h + 16;
  };

  present.forEach((n) => {
    const hosts = inNet(n.id);
    const onSpine = router && n.id !== 'dmz';
    out.push(<text key={`l-${n.id}`} x={8} y={y + 10} fontSize={11} style={{ fill: 'var(--muted)' }}>{n.label}</text>);
    const by = y + 18;
    out.push(<line key={`b-${n.id}`} x1={10} y1={by} x2={onSpine ? SPINE : BOX_X + BOX_W} y2={by} stroke={n.color} strokeWidth={3} />);
    if (onSpine) busY.push(by);
    let top = by + 10;
    for (const id of hosts) top += hostBox(id, info(id)!.lines, n.color, top) + 8;
    out.push(<line key={`s-${n.id}`} x1={12} y1={by} x2={12} y2={top - 8 - boxH(info(hosts[hosts.length - 1])!.lines) / 2} stroke={n.color} />);
    y = top + 8;
    // The router sits after the first routed network, between the networks it joins.
    if (router && n.id === routed[0]?.id) routerBox();
  });
  if (router && busY.length) {
    const ys = [...busY, rtrY];
    out.push(<line key="spine" x1={SPINE} y1={Math.min(...ys)} x2={SPINE} y2={Math.max(...ys)} stroke="var(--muted)" strokeWidth={2} />);
  }
  const sw = inNet('switch');
  if (sw.length) {
    out.push(<text key="l-sw" x={8} y={y + 10} fontSize={11} style={{ fill: 'var(--muted)' }}>Access switch (every LAN port)</text>);
    y += 18;
    for (const id of sw) y += hostBox(id, info(id)!.lines, 'var(--border)', y) + 8;
  }
  const names = [...ids, ...(router ? ['rtr01'] : [])];
  return (
    <svg viewBox={`0 0 ${W} ${y + 4}`} width="100%" style={{ maxWidth: 480 }} role="img" aria-label={`Lab topology: ${names.join(', ')}`}>
      {out}
    </svg>
  );
}

/**
 * The topology card content. With a lab view it draws only that lab's machines and offers
 * the whole network behind a toggle; without one it draws the whole network.
 */
export function Topology({ view }: { view?: LabTopology }) {
  const [all, setAll] = useState(false);
  if (!view) return <FullTopology />;
  return (
    <>
      {all ? <FullTopology /> : <LabTopologyView view={view} />}
      <p className="small" style={{ marginTop: 6 }}>
        <button type="button" className="link" aria-pressed={all} onClick={() => setAll((a) => !a)}>{all ? 'Show only this lab\'s machines' : 'Show the whole network'}</button>
      </p>
    </>
  );
}

function FullTopology() {
  const box = (x: number, y: number, title: string, lines: string[], w = 150) => (
    <g>
      <rect x={x} y={y} width={w} height={22 + lines.length * 14} rx={6} fill="var(--panel-2)" stroke="var(--border)" />
      <text x={x + 8} y={y + 16} fontWeight={700} fontSize={12} style={{ fill: 'var(--text)' }}>{title}</text>
      {lines.map((l, i) => <text key={i} x={x + 8} y={y + 31 + i * 14} className="mono" style={{ fill: 'var(--muted)', fontSize: 9.5 }}>{l}</text>)}
    </g>
  );
  return (
    <svg viewBox="0 0 340 1342" width="100%" style={{ maxWidth: 480 }} role="img" aria-label="Lab topology">
      <text x={8} y={14} fontSize={11} style={{ fill: 'var(--muted)' }}>VLAN 10 office · 10.0.10.0/24</text>
      <line x1={10} y1={22} x2={330} y2={22} stroke="var(--accent)" strokeWidth={3} />
      {box(4, 34, 'ws01', ['10.0.10.25', 'static (alice)'], 98)}
      {box(118, 34, 'ws02', ['DHCP client', 'laptop (dana)'], 98)}
      {box(222, 34, 'ns1', ['10.0.10.53', '2001:db8:10::53', 'BIND + dhcpd'], 114)}
      <line x1={53} y1={22} x2={53} y2={34} stroke="var(--accent)" />
      <line x1={167} y1={22} x2={167} y2={34} stroke="var(--accent)" />
      <line x1={279} y1={22} x2={279} y2={34} stroke="var(--accent)" />
      <line x1={110} y1={22} x2={110} y2={110} stroke="var(--accent)" />
      {box(40, 110, 'rtr01', ['eth0 10.0.10.1', 'eth1 10.0.20.1', 'eth2 203.0.113.2', 'eth3.30 10.0.30.1', 'NAT, nft, radvd,', 'dhcpd -6, dhcrelay'], 150)}
      <text x={236} y={112} fontSize={11} style={{ fill: 'var(--muted)' }}>Internet</text>
      <text x={236} y={124} className="mono" style={{ fill: 'var(--muted)', fontSize: 9.5 }}>203.0.113.0/24</text>
      <line x1={190} y1={150} x2={240} y2={150} stroke="var(--warn)" strokeWidth={2} />
      {box(240, 132, 'ext01', ['203.0.113.80', 'nginx :80, :443'], 96)}
      <line x1={115} y1={216} x2={115} y2={250} stroke="var(--ok)" />
      <path d="M190 192 H322 V250" fill="none" stroke="var(--lane)" strokeDasharray="5 3" />
      <text x={196} y={206} style={{ fill: 'var(--muted)', fontSize: 9.5 }}>trunk, tagged 30</text>
      <text x={8} y={244} fontSize={11} style={{ fill: 'var(--muted)' }}>VLAN 20 servers</text>
      <line x1={10} y1={250} x2={190} y2={250} stroke="var(--ok)" strokeWidth={3} />
      <text x={214} y={244} fontSize={11} style={{ fill: 'var(--muted)' }}>VLAN 30 dev</text>
      <line x1={199} y1={250} x2={330} y2={250} stroke="var(--lane)" strokeWidth={3} />
      <line x1={115} y1={250} x2={115} y2={262} stroke="var(--ok)" />
      <line x1={270} y1={250} x2={270} y2={262} stroke="var(--lane)" />
      {box(40, 262, 'srv01', ['10.0.20.10', '2001:db8:20::10', 'sshd :22, nginx :80 :443'], 150)}
      {box(208, 262, 'dev01', ['10.0.30.25', 'IPv6 SLAAC', '2001:db8:30::/64'], 128)}
      <path d="M201 250 V358 H208" fill="none" stroke="var(--lane)" />
      <path d="M24 250 V358 H40" fill="none" stroke="var(--ok)" />
      {box(40, 336, 'win01', ['10.0.20.30', 'Windows Server 2022', 'IIS, RDP, SMB, WinRM'], 150)}
      <path d="M24 358 V432 H40" fill="none" stroke="var(--ok)" />
      {box(40, 410, 'dc01', ['10.0.20.5', 'AD DS + DNS, LDAPS :636', 'ad.corp.lab (CORP)'], 150)}
      {box(208, 336, 'dev02', ['DHCP via relay', 'DHCPv6 from rtr01'], 124)}
      <path d="M24 432 V510 H40" fill="none" stroke="var(--ok)" />
      {box(40, 488, 'fw01', ['pfSense 2.7.2', 'WAN vtnet0 203.0.113.10', 'LAN vtnet1 10.0.20.254', 'DMZ vtnet2 172.16.50.1'], 150)}
      <text x={214} y={452} fontSize={11} style={{ fill: 'var(--muted)' }}>DMZ</text>
      <text x={214} y={464} className="mono" style={{ fill: 'var(--muted)', fontSize: 9.5 }}>172.16.50.0/24</text>
      <path d="M190 552 H200 V496 H208" fill="none" stroke="var(--c-orange)" strokeWidth={2} />
      {box(208, 474, 'dmz01', ['172.16.50.10', 'nginx :80 (portal)'], 128)}
      <text x={214} y={540} style={{ fill: 'var(--muted)', fontSize: 9.5 }}>WAN: Internet,</text>
      <text x={214} y={552} style={{ fill: 'var(--muted)', fontSize: 9.5 }}>portal published</text>
      <path d="M24 510 V596 H40" fill="none" stroke="var(--ok)" />
      {box(40, 574, 'dock01', ['10.0.20.40', 'Docker Engine 26', 'containers on docker0 / br-*'], 150)}
      <path d="M24 596 V670 H40" fill="none" stroke="var(--ok)" />
      {box(40, 648, 'log01', ['10.0.20.50', 'rsyslog: TCP/UDP 514', 'central logs per host'], 150)}
      <path d="M24 670 V744 H40" fill="none" stroke="var(--ok)" />
      {box(40, 722, 'fs01', ['10.0.20.60', 'NFS 2049, Samba 445', 'projects, office, software'], 150)}
      <path d="M24 744 V818 H40" fill="none" stroke="var(--ok)" />
      {box(40, 796, 'mail01', ['10.0.20.25', 'Postfix 25/587, Dovecot 993', 'MX for corp.lab'], 150)}
      <path d="M24 818 V892 H40" fill="none" stroke="var(--ok)" />
      {box(40, 870, 'db01', ['10.0.20.35', 'PostgreSQL 15 :5432', 'database inventory'], 150)}
      <path d="M24 892 V966 H40" fill="none" stroke="var(--ok)" />
      {box(40, 944, 'bak01', ['10.0.20.45', 'restic repositories (SFTP :22)', 'nightly backups of servers'], 150)}
      <path d="M24 966 V1040 H40" fill="none" stroke="var(--ok)" />
      {box(40, 1018, 'mon01', ['10.0.20.55', 'Prometheus :9090, Alertmanager', 'scrapes :9100, polls SNMP'], 150)}
      <path d="M24 1040 V1114 H40" fill="none" stroke="var(--ok)" />
      {box(40, 1092, 'rad01', ['10.0.20.65', 'FreeRADIUS UDP 1812', 'logins to rtr01, users from AD'], 150)}
      <path d="M24 1114 V1188 H40" fill="none" stroke="var(--ok)" strokeDasharray="4 3" />
      {box(40, 1166, 'kube01', ['10.0.20.90', 'k3s server + worker', 'pods 10.42.0.0/24, NodePorts'], 150)}
      <path d="M24 1188 V1262 H40" fill="none" stroke="var(--ok)" strokeDasharray="4 3" />
      {box(40, 1240, 'kube02', ['10.0.20.91', 'k3s agent (worker)', 'pods 10.42.1.0/24'], 150)}
      <text x={200} y={1220} style={{ fill: 'var(--muted)', fontSize: 9.5 }}>Kubernetes lesson,</text>
      <text x={200} y={1232} style={{ fill: 'var(--muted)', fontSize: 9.5 }}>tickets and Lab 11 only</text>
      <text x={8} y={1322} style={{ fill: 'var(--muted)', fontSize: 9.5 }}>All LAN ports are on sw01 (VLAN-aware Linux bridge): access ports for</text>
      <text x={8} y={1334} style={{ fill: 'var(--muted)', fontSize: 9.5 }}>VLAN 10/20/30, trunk swp7 to rtr01 eth3. Console: sw01.</text>
    </svg>
  );
}
