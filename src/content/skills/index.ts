import type { Skill } from '../types';
import { LESSON_SKILLS as IPNET } from './ipnet';
import { LESSON_SKILLS as TRANSPORT } from './transport';
import { LESSON_SKILLS as DHCP } from './dhcp';
import { LESSON_SKILLS as NAT } from './nat';
import { LESSON_SKILLS as VLAN } from './vlan';
import { LESSON_SKILLS as IPV6 } from './ipv6';
import { LESSON_SKILLS as NETIF } from './netif';
import { LESSON_SKILLS as MTU } from './mtu';
import { LESSON_SKILLS as TLS } from './tls';
import { LESSON_SKILLS as SSH } from './ssh';
import { LESSON_SKILLS as NFTABLES } from './nftables';
import { LESSON_SKILLS as PFSENSE } from './pfsense';
import { LESSON_SKILLS as WINDOWS_FIREWALL } from './windows-firewall';
import { LESSON_SKILLS as WINDOWS_RDP } from './windows-rdp';
import { LESSON_SKILLS as AD_KERBEROS } from './ad-kerberos';
import { LESSON_SKILLS as KERBEROS } from './kerberos';
import { LESSON_SKILLS as GPO } from './gpo';
import { LESSON_SKILLS as DOCKER } from './docker';
import { LESSON_SKILLS as SYSTEMD } from './systemd';
import { LESSON_SKILLS as KUBERNETES } from './kubernetes';
import { LESSON_SKILLS as NETOPS } from './netops';
import { LESSON_SKILLS as RECOVERY } from './recovery';
import { LESSON_SKILLS as WEBPROXY } from './webproxy';
import { LESSON_SKILLS as NTP } from './ntp';
import { LESSON_SKILLS as LOGGING } from './logging';
import { LESSON_SKILLS as NFS } from './nfs';
import { LESSON_SKILLS as SMB } from './smb';
import { LESSON_SKILLS as EMAIL } from './email';
import { LESSON_SKILLS as DATABASE } from './database';
import { LESSON_SKILLS as BACKUP } from './backup';
import { LESSON_SKILLS as MONITORING } from './monitoring';
import { LESSON_SKILLS as IDENTITY } from './identity';

/** Skills & drills by lesson id. A lesson without skills has no Skills tab. */
export const SKILLS: Record<string, Skill[]> = {
  'ipnet': IPNET,
  'transport': TRANSPORT,
  'dhcp': DHCP,
  'nat': NAT,
  'vlan': VLAN,
  'ipv6': IPV6,
  'netif': NETIF,
  'mtu': MTU,
  'tls': TLS,
  'ssh': SSH,
  'nftables': NFTABLES,
  'pfsense': PFSENSE,
  'windows-firewall': WINDOWS_FIREWALL,
  'windows-rdp': WINDOWS_RDP,
  'ad-kerberos': AD_KERBEROS,
  'kerberos': KERBEROS,
  'gpo': GPO,
  'docker': DOCKER,
  'systemd': SYSTEMD,
  'kubernetes': KUBERNETES,
  'netops': NETOPS,
  'recovery': RECOVERY,
  'webproxy': WEBPROXY,
  'ntp': NTP,
  'logging': LOGGING,
  'nfs': NFS,
  'smb': SMB,
  'email': EMAIL,
  'database': DATABASE,
  'backup': BACKUP,
  'monitoring': MONITORING,
  'identity': IDENTITY,
};

export const ALL_SKILLS: Skill[] = Object.values(SKILLS).flat();
