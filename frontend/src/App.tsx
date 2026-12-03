import { useEffect, useState } from 'react';
import { api, type Config } from './api';
import { ErrorBox, usePoll } from './components/ui';
import AgentSimulator from './tabs/AgentSimulator';
import Auditor from './tabs/Auditor';
import Mempool from './tabs/Mempool';
import ConsensusArena from './tabs/ConsensusArena';
import ChainExplorer from './tabs/ChainExplorer';

const TABS = ['agent', 'review', 'mempool', 'consensus', 'chain'] as const;
type Tab = (typeof TABS)[number];

function loadTab(): Tab {
  try {
    const t = localStorage.getItem('ledger.tab');
    return (TABS as readonly string[]).includes(t ?? '') ? (t as Tab) : 'agent';
  } catch {
    return 'agent';
  }
}

// WebCrypto (subtle) only exists in secure contexts: https:// or localhost.
const secureContext = typeof window !== 'undefined' && window.isSecureContext && !!globalThis.crypto?.subtle;

export default function App() {
  const [tab, setTab] = useState<Tab>(loadTab);
  const [config, setConfig] = useState<Config | null>(null);
  const [configErr, setConfigErr] = useState<unknown>(null);
  const [resetErr, setResetErr] = useState<unknown>(null);
  const [stats, statsErr, reloadStats] = usePoll(api.stats, 2000);

  // Retry until the node answers (it may be started after the page is opened).
  useEffect(() => {
    if (config) return;
    let cancelled = false;
    const attempt = () =>
      api.config().then(
        (c) => {
          if (!cancelled) {
            setConfig(c);
            setConfigErr(null);
          }
        },
        (e) => {
          if (!cancelled) {
            setConfigErr(e);
            timer = setTimeout(attempt, 3000);
          }
        },
      );
    let timer: ReturnType<typeof setTimeout> | undefined;
    attempt();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [config]);
  useEffect(() => {
    try {
      localStorage.setItem('ledger.tab', tab);
    } catch {
      /* storage unavailable */
    }
  }, [tab]);

  const steps: { id: Tab; n: string; t: string; c?: number | string }[] = [
    { id: 'agent', n: '1 · Agents', t: 'Agent work', c: stats?.work_total },
    { id: 'review', n: '2 · Human', t: 'Review & sign', c: stats?.pending_review },
    { id: 'mempool', n: '3 · Pending', t: 'Mempool', c: stats?.mempool },
    { id: 'consensus', n: '4 · Consensus', t: 'Consensus arena', c: stats?.consensus_running ? '🛡' : undefined },
    { id: 'chain', n: '5 · Ledger', t: 'Chain', c: stats ? `#${stats.height}` : undefined },
  ];

  const resetAll = async () => {
    if (!confirm('Delete all work items, transactions and blocks (keeps genesis, nodes and auditors)?')) return;
    setResetErr(null);
    try {
      await api.reset();
    } catch (e) {
      setResetErr(e);
    }
    reloadStats();
  };

  return (
    <div className="app">
      <header className="header">
        <div>
          <h1>AI Agent Accountability Ledger</h1>
          <div className="sub">
            Permissioned PoW/PoS simulator (10–20 nodos) · human signatures for medium-confidence AI work
            {config && (
              <>
                {' '}
                · rules <code>{config.rules_version}</code>
              </>
            )}
          </div>
        </div>
        <div className="spacer" />
        <button className="btn small danger" onClick={resetAll}>
          Reset demo data
        </button>
      </header>

      {!secureContext && (
        <ErrorBox error="This page is not a secure context, so the browser disables WebCrypto and reviewers cannot create keys or sign. Open it via http://localhost / http://127.0.0.1 or over https." />
      )}
      {!!(statsErr || (configErr && !config)) && (
        <ErrorBox error={`Cannot reach the C++ node: ${String(statsErr ?? configErr)}. Is ledger_server running?`} />
      )}
      <ErrorBox error={resetErr} />

      <nav className="flow">
        {steps.map((s) => (
          <button key={s.id} className={`step${tab === s.id ? ' active' : ''}`} onClick={() => setTab(s.id)}>
            <div className="n">{s.n}</div>
            <div className="t">{s.t}</div>
            {s.c !== undefined && <div className="c">{s.c}</div>}
          </button>
        ))}
      </nav>

      {config && (
        <main>
          {tab === 'agent' && <AgentSimulator config={config} onChange={reloadStats} onGoReview={() => setTab('review')} />}
          {tab === 'review' && <Auditor onChange={reloadStats} onGoMempool={() => setTab('mempool')} />}
          {tab === 'mempool' && <Mempool onGoConsensus={() => setTab('consensus')} />}
          {tab === 'consensus' && <ConsensusArena config={config} onChange={reloadStats} onGoChain={() => setTab('chain')} />}
          {tab === 'chain' && <ChainExplorer />}
        </main>
      )}
    </div>
  );
}
