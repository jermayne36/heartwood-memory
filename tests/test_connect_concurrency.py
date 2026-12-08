"""Two independent MCP writers contend for one local SQLite store."""
from __future__ import annotations

import multiprocessing
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def _writer(path, name, barrier, result):
    from heartwood import Heartwood, LocalKmsCustodian
    from heartwood.importers.markdown import dev_models
    from heartwood.adapters.mcp_server import MCPMemoryAPI
    embedder, reranker = dev_models()
    db = Heartwood(path=path, tenant='tenant:shared-tools', embedder=embedder,
                   reranker=reranker, index='numpy',
                   key_custodian=LocalKmsCustodian(bytes([73]) * 32, key_id='test-shared-root'))
    try:
        api = MCPMemoryAPI(db)
        for index in range(12):
            # Both processes hold the same DB open, then enter remember together.
            barrier.wait(timeout=30)
            api.remember(f'{name} concurrent shared memory {index}', subject='repo:shared',
                         created_by=f'agent:{name}')
        result.put((name, 'ok'))
    except Exception as exc:
        result.put((name, repr(exc)))
        raise
    finally:
        db.close()


def test_two_simultaneous_writer_processes(tmp_path):
    from heartwood import Heartwood, LocalKmsCustodian
    from heartwood.importers.markdown import dev_models
    path = str(tmp_path / 'shared.sqlite')
    ctx = multiprocessing.get_context('spawn')
    barrier, result = ctx.Barrier(2), ctx.Queue()
    writers = [ctx.Process(target=_writer, args=(path, tool, barrier, result))
               for tool in ('claude-code', 'codex')]
    try:
        for process in writers:
            process.start()
        for process in writers:
            process.join(timeout=60)
        assert all(p.exitcode == 0 for p in writers), [p.exitcode for p in writers]
        assert sorted(result.get(timeout=5) for _ in writers) == [('claude-code', 'ok'), ('codex', 'ok')]
        embedder, reranker = dev_models()
        db = Heartwood(path=path, tenant='tenant:shared-tools', embedder=embedder,
                       reranker=reranker, index='numpy',
                       key_custodian=LocalKmsCustodian(bytes([73]) * 32, key_id='test-shared-root'))
        try:
            rows = db.store.conn.execute('SELECT created_by,COUNT(*) FROM memories GROUP BY created_by ORDER BY created_by').fetchall()
            assert [tuple(row) for row in rows] == [('agent:claude-code', 12), ('agent:codex', 12)]
            # Read decrypted notes from a fresh process-local client too.
            from heartwood.adapters.mcp_server import MCPMemoryAPI
            found = MCPMemoryAPI(db).recall('concurrent shared memory', subject='repo:shared', k=30)
            assert len(found['results']) == 20  # MCP recall caps k at 20; all 24 rows checked above.
            assert {r['created_by'] for r in found['results']} == {'agent:claude-code', 'agent:codex'}
        finally:
            db.close()
    finally:
        for process in writers:
            if process.is_alive():
                process.terminate()
                process.join()
