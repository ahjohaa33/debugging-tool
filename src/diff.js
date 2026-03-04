function pickRelevantSnapshot(r) {
  // avoid diffing noisy fields like timestamps
  return {
    target: r.target,
    forms: r.dom?.forms?.map(f => ({
      id: f.id, name: f.name, method: f.method, action: f.action, enctype: f.enctype,
      inputNames: (f.inputs || []).map(i => i.name).filter(Boolean).sort()
    })) || [],
    endpoints: r.submission?.observedEndpoints || [],
    tokens: (r.tokens || []).map(t => ({ name: t.name, suspectedTypes: t.suspectedTypes, location: t.location })).sort((a,b)=>a.name.localeCompare(b.name)),
    frameworkHints: r.frameworkHints || [],
  };
}

function setDiff(aArr, bArr) {
  const a = new Set(aArr);
  const b = new Set(bArr);
  const added = [...b].filter(x => !a.has(x));
  const removed = [...a].filter(x => !b.has(x));
  return { added, removed, changed: added.length > 0 || removed.length > 0 };
}

export function diffSnapshots(prev, next) {
  const a = pickRelevantSnapshot(prev);
  const b = pickRelevantSnapshot(next);

  const formKeysA = a.forms.map(f => JSON.stringify(f));
  const formKeysB = b.forms.map(f => JSON.stringify(f));
  const forms = setDiff(formKeysA, formKeysB);

  const endpoints = setDiff(a.endpoints, b.endpoints);

  const tokenKeysA = a.tokens.map(t => JSON.stringify(t));
  const tokenKeysB = b.tokens.map(t => JSON.stringify(t));
  const tokens = setDiff(tokenKeysA, tokenKeysB);

  const frameworks = setDiff(a.frameworkHints, b.frameworkHints);

  const changed = forms.changed || endpoints.changed || tokens.changed || frameworks.changed;

  return {
    changed,
    summary: {
      forms: { added: forms.added.length, removed: forms.removed.length },
      endpoints: { added: endpoints.added.length, removed: endpoints.removed.length },
      tokens: { added: tokens.added.length, removed: tokens.removed.length },
      frameworks: { added: frameworks.added.length, removed: frameworks.removed.length }
    },
    details: { forms, endpoints, tokens, frameworks }
  };
}