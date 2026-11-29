import { describe, expect, it } from 'vitest';
import { GUIDED_LABS } from '../src/engine/labs';
import { CATALOG, labTopology } from '../src/ui/components/Topology';

describe('lab topology views', () => {
  it('every lab has its own view instead of the whole network', () => {
    for (const lab of GUIDED_LABS) expect(labTopology(lab), lab.id).toBeDefined();
  });

  it.each(GUIDED_LABS.map((l) => [l.id, l] as const))('%s: draws known machines that exist in the lab, including every terminal', (_id, lab) => {
    const view = labTopology(lab)!;
    const world = lab.build();
    const added = new Set((view.added ?? []).map((a) => a.id));
    const shown = new Set([...view.hosts, ...added]);
    for (const h of shown) {
      expect(world.hosts[h], `${h} is not a machine of ${lab.id}`).toBeDefined();
      if (h !== 'rtr01') expect(CATALOG[h] ?? (added.has(h) ? {} : undefined), `${h} has no topology entry`).toBeDefined();
    }
    // A machine that only this lab has must be declared as added, not taken from the standard catalogue.
    for (const a of added) expect(CATALOG[a], `${a} is a standard machine`).toBeUndefined();
    for (const t of lab.terminals) expect(shown.has(t.hostId), `${lab.id}: terminal host ${t.hostId} is missing from the topology`).toBe(true);
    for (const f of view.focus ?? []) expect(shown.has(f), `${lab.id}: focus ${f} is not drawn`).toBe(true);
    // Fewer machines than the whole network: that is the point of a lab view.
    expect(shown.size).toBeLessThan(Object.keys(CATALOG).length);
  });
});
