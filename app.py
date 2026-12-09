from __future__ import annotations

from contextlib import contextmanager
import os
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Iterator

from flask import Flask, jsonify, request, send_from_directory

app = Flask(__name__, static_folder='static', static_url_path='/static')
DB_PATH = (
    Path(tempfile.gettempdir()) / 'kubeguard_demo.db'
    if os.environ.get('VERCEL')
    else Path(__file__).with_name('demo.db')
)

SAMPLE_PODS = [
    (
        'web-api',
        'production',
        'node-pool-a-01',
        22,
        34,
        'nginx',
        'approved',
        'internal-ingress.svc:443',
        92,
        'sha256:a1b2c3d4',
        'sha256:a1b2c3d4',
        'main@8f3a12c',
        'Running',
        '',
    ),
    (
        'batch-job',
        'analytics',
        'node-pool-a-02',
        94,
        62,
        'python',
        'approved',
        'bigquery.googleapis.com:443',
        88,
        'sha256:b2c3d4e5',
        'sha256:b2c3d4e5',
        'main@7c1e90a',
        'Running',
        'Expected nightly ETL compute spike; verified legitimate activity.',
    ),
    (
        'payment-worker',
        'payments',
        'node-pool-b-01',
        92,
        71,
        'unexpected-miner',
        'unapproved',
        '198.51.100.42:3333',
        4,
        'sha256:c3d4e5f6',
        'sha256:c3d4e5f6',
        'main@4b9d21f',
        'Running',
        '',
    ),
    (
        'auth-proxy',
        'security',
        'node-pool-a-01',
        18,
        28,
        'envoy',
        'approved',
        'idp.internal.svc:443',
        95,
        'sha256:e5f6a7b8',
        'sha256:e5f6a7b8',
        'main@9a2c44d',
        'Running',
        '',
    ),
    (
        'staging-worker',
        'staging',
        'node-pool-c-01',
        76,
        54,
        'node',
        'unapproved',
        '203.0.113.19:8443',
        22,
        'sha256:d4e5f6a1',
        'sha256:f9990011',
        'feat/cache@1d4f88b',
        'Running',
        'Image digest drift detected vs GitOps manifest.',
    ),
    (
        'cache-redis',
        'production',
        'node-pool-b-02',
        41,
        68,
        'redis-server',
        'approved',
        'internal-mesh.svc:6379',
        79,
        'sha256:f6a7b8c9',
        'sha256:f6a7b8c9',
        'main@8f3a12c',
        'Running',
        '',
    ),
]

EXPECTED_COLUMNS = {
    'name',
    'namespace',
    'node',
    'cpu',
    'memory',
    'process',
    'network',
    'network_dest',
    'activity',
    'approved',
    'running',
    'git_commit',
    'status',
    'analyst_note',
}


@contextmanager
def get_db() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(reset: bool = False) -> None:
    with get_db() as conn:
        if reset:
            conn.execute('DROP TABLE IF EXISTS pods')
            conn.execute('DROP TABLE IF EXISTS history')
        else:
            cols = {
                row['name']
                for row in conn.execute('PRAGMA table_info(pods)').fetchall()
            }
            if cols and not EXPECTED_COLUMNS.issubset(cols):
                conn.execute('DROP TABLE IF EXISTS pods')
                conn.execute('DROP TABLE IF EXISTS history')

        conn.execute(
            '''
            CREATE TABLE IF NOT EXISTS pods (
                name TEXT PRIMARY KEY,
                namespace TEXT NOT NULL,
                node TEXT NOT NULL,
                cpu INTEGER NOT NULL,
                memory INTEGER NOT NULL,
                process TEXT NOT NULL,
                network TEXT NOT NULL,
                network_dest TEXT NOT NULL,
                activity INTEGER NOT NULL,
                approved TEXT NOT NULL,
                running TEXT NOT NULL,
                git_commit TEXT NOT NULL,
                status TEXT NOT NULL,
                analyst_note TEXT DEFAULT ''
            )
            '''
        )
        conn.execute(
            '''
            CREATE TABLE IF NOT EXISTS history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pod TEXT NOT NULL,
                action TEXT NOT NULL,
                actor TEXT NOT NULL DEFAULT 'Analyst (Local)',
                details TEXT NOT NULL DEFAULT '',
                time TEXT DEFAULT CURRENT_TIMESTAMP
            )
            '''
        )

        existing = conn.execute('SELECT COUNT(*) AS cnt FROM pods').fetchone()['cnt']
        if existing == 0:
            conn.executemany(
                'INSERT OR IGNORE INTO pods VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                SAMPLE_PODS,
            )
            conn.execute(
                'INSERT INTO history (pod, action, actor, details) VALUES (?,?,?,?)',
                (
                    'cluster-lab',
                    'Initialized local GitOps & runtime telemetry baseline',
                    'System',
                    'Loaded 6 simulated Kubernetes workloads across 4 namespaces.',
                ),
            )


def assess(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    pod = dict(row)
    evidence: list[str] = []
    evidence_details: list[dict[str, Any]] = []
    score = 0

    rules = [
        (
            pod['cpu'] >= 80,
            20,
            'High CPU',
            f"CPU utilization at {pod['cpu']}% (>= 80% threshold)",
        ),
        (
            pod['process'] in ('unexpected-miner', 'xmrig-worker', 'kworker-miner'),
            35,
            'Unexpected process',
            f"Suspicious binary '{pod['process']}' outside container baseline",
        ),
        (
            pod['network'] == 'unapproved',
            25,
            'Unapproved network connection',
            f"Egress to unapproved endpoint {pod['network_dest']}",
        ),
        (
            pod['activity'] < 10,
            15,
            'Low legitimate activity',
            f"Business/request activity dropped to {pod['activity']}% (< 10%)",
        ),
        (
            pod['approved'] != pod['running'],
            5,
            'Image mismatch',
            f"Running digest {pod['running']} differs from GitOps {pod['approved']}",
        ),
    ]

    for matched, points, label, detail in rules:
        if matched:
            score += points
            evidence.append(label)
            evidence_details.append({'rule': label, 'points': points, 'detail': detail})

    if score >= 80:
        severity = 'Critical'
    elif score >= 60:
        severity = 'High'
    elif score >= 25:
        severity = 'Medium'
    else:
        severity = 'Low'

    pod.update(
        score=score,
        severity=severity,
        evidence=evidence,
        evidence_details=evidence_details,
        alert=score >= 60,
        drift=pod['approved'] != pod['running'],
    )
    return pod


@app.route('/')
def home() -> Any:
    return send_from_directory(app.root_path, 'index.html')


@app.route('/api/pods')
def get_pods() -> Any:
    with get_db() as conn:
        rows = conn.execute('SELECT * FROM pods ORDER BY name ASC').fetchall()
        assessed = [assess(r) for r in rows]
        assessed.sort(key=lambda x: (-x['score'], x['name']))
        return jsonify(assessed)


@app.route('/api/isolate', methods=['POST'])
def isolate_pod() -> Any:
    data = request.get_json(silent=True) or {}
    name = data.get('name')
    note = (data.get('note') or '').strip()

    with get_db() as conn:
        row = conn.execute('SELECT * FROM pods WHERE name = ?', (name,)).fetchone()
        if not row or not assess(row)['alert'] or data.get('approved') is not True:
            return (
                jsonify(error='Analyst approval and a flagged workload required'),
                400,
            )

        if row['status'] != 'Isolated':
            if note:
                conn.execute(
                    "UPDATE pods SET status = 'Isolated', analyst_note = ? WHERE name = ?",
                    (note, name),
                )
            else:
                conn.execute(
                    "UPDATE pods SET status = 'Isolated' WHERE name = ?",
                    (name,),
                )
            conn.execute(
                'INSERT INTO history (pod, action, actor, details) VALUES (?,?,?,?)',
                (
                    name,
                    'Simulated NetworkPolicy isolation',
                    'Analyst (Local)',
                    note or 'Applied deny-all ingress/egress NetworkPolicy in local lab.',
                ),
            )
    return jsonify(ok=True)


@app.route('/api/restore', methods=['POST'])
def restore_pod() -> Any:
    data = request.get_json(silent=True) or {}
    name = data.get('name')
    if data.get('approved') is not True:
        return jsonify(error='Analyst approval required to restore workload'), 400

    with get_db() as conn:
        row = conn.execute('SELECT * FROM pods WHERE name = ?', (name,)).fetchone()
        if not row:
            return jsonify(error='Workload not found'), 404
        if row['status'] == 'Isolated':
            conn.execute("UPDATE pods SET status = 'Running' WHERE name = ?", (name,))
            conn.execute(
                'INSERT INTO history (pod, action, actor, details) VALUES (?,?,?,?)',
                (
                    name,
                    'Restored workload from simulated isolation',
                    'Analyst (Local)',
                    'Removed simulated NetworkPolicy quarantine.',
                ),
            )
    return jsonify(ok=True)


@app.route('/api/pods/<name>/note', methods=['POST'])
def save_note(name: str) -> Any:
    data = request.get_json(silent=True) or {}
    note = (data.get('note') or '').strip()
    with get_db() as conn:
        row = conn.execute('SELECT name FROM pods WHERE name = ?', (name,)).fetchone()
        if not row:
            return jsonify(error='Workload not found'), 404
        conn.execute('UPDATE pods SET analyst_note = ? WHERE name = ?', (note, name))
        conn.execute(
            'INSERT INTO history (pod, action, actor, details) VALUES (?,?,?,?)',
            (name, 'Updated analyst investigation note', 'Analyst (Local)', note or '(cleared note)'),
        )
    return jsonify(ok=True)


@app.route('/api/simulate', methods=['POST'])
def simulate_scenario() -> Any:
    data = request.get_json(silent=True) or {}
    scenario = data.get('scenario', 'cryptojacker')

    with get_db() as conn:
        if scenario == 'cryptojacker':
            conn.execute(
                '''
                INSERT OR REPLACE INTO pods VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ''',
                (
                    'rogue-miner-01',
                    'payments',
                    'node-pool-b-02',
                    97,
                    78,
                    'xmrig-worker',
                    'unapproved',
                    '192.0.2.77:4444',
                    2,
                    'sha256:99aa11bb',
                    'sha256:deadbeef',
                    'hotfix/unknown',
                    'Running',
                    'Simulated runtime cryptojacking + image drift scenario.',
                ),
            )
            conn.execute(
                'INSERT INTO history (pod, action, actor, details) VALUES (?,?,?,?)',
                (
                    'rogue-miner-01',
                    'Simulated threat injected (Cryptojacking + Drift)',
                    'Lab Simulator',
                    'Injected high-CPU xmrig-worker with unapproved stratum egress.',
                ),
            )
        elif scenario == 'drift':
            conn.execute(
                '''
                UPDATE pods
                SET running = 'sha256:0000cafe', network = 'unapproved', network_dest = '198.51.100.99:9001'
                WHERE name = 'web-api'
                '''
            )
            conn.execute(
                'INSERT INTO history (pod, action, actor, details) VALUES (?,?,?,?)',
                (
                    'web-api',
                    'Simulated GitOps image drift & suspicious egress',
                    'Lab Simulator',
                    'Modified running digest vs GitOps manifest.',
                ),
            )
        else:
            return jsonify(error='Unknown simulation scenario'), 400

    return jsonify(ok=True)


@app.route('/api/history')
def get_history() -> Any:
    with get_db() as conn:
        rows = conn.execute('SELECT * FROM history ORDER BY id DESC').fetchall()
        return jsonify([dict(r) for r in rows])


@app.route('/api/reset', methods=['POST'])
def reset_demo() -> Any:
    init_db(reset=True)
    return jsonify(ok=True)


init_db()

if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
