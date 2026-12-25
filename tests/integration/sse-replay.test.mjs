import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { createMcpExpressApp } from '@modelcontextprotocol/sdk/server/express.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { LoggingMessageNotificationSchema } from '@modelcontextprotocol/sdk/types.js';

const project = fileURLToPath(new URL('../../', import.meta.url));
const host = '127.0.0.1';
const requestOptions = { timeout: 5000 };

class RecordingEventStore {
    events = [];
    replays = [];

    async storeEvent(streamId, message) {
        const id = randomUUID();
        this.events.push({ id, streamId, message });
        return id;
    }

    async getStreamIdForEventId(id) {
        return this.events.find(event => event.id === id)?.streamId;
    }

    async replayEventsAfter(lastEventId, { send }) {
        const cursor = this.events.findIndex(event => event.id === lastEventId);
        assert.notEqual(cursor, -1, 'the replay cursor was stored by the upstream');
        const { streamId } = this.events[cursor];
        const ids = [];
        this.replays.push({ lastEventId, ids });
        for (const event of this.events.slice(cursor + 1)) {
            if (event.streamId !== streamId) continue;
            ids.push(event.id);
            await send(event.id, event.message);
        }
        return streamId;
    }

    idForLog(data) {
        return this.events.find(event => event.message.params?.data === data)?.id;
    }
}

async function waitFor(read, description) {
    const deadline = Date.now() + requestOptions.timeout;
    do {
        const value = read();
        if (value) return value;
        await delay(20);
    } while (Date.now() < deadline);
    assert.fail('Timed out waiting for ' + description);
}

function launchProxy(upstreamUrl) {
    const processHandle = spawn(process.env.PYTHON || 'python3', [
        '-u', '-m', 'agent_pledge', 'proxy', '--host', host, '--port', '0',
        '--upstream-url', upstreamUrl,
    ], {
        cwd: project,
        env: { ...process.env, PYTHONPATH: join(project, 'src'), PYTHONDONTWRITEBYTECODE: '1' },
        stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    let startupError;
    processHandle.stdout.on('data', chunk => { stdout += chunk; });
    processHandle.stderr.on('data', chunk => { stderr += chunk; });
    processHandle.on('error', error => { startupError = error; });

    return {
        async endpoint() {
            const match = await waitFor(() => {
                if (startupError) throw startupError;
                if (processHandle.exitCode !== null) {
                    assert.fail('Stock proxy exited during startup:\n' + stdout + stderr);
                }
                return stdout.match(/listening on (http:\/\/127\.0\.0\.1:\d+)\r?\n/);
            }, 'the stock proxy to start');
            return new URL('/mcp', match[1]);
        },
        async close() {
            if (processHandle.pid === undefined || processHandle.exitCode !== null || processHandle.signalCode !== null) return;
            const exited = once(processHandle, 'exit');
            processHandle.kill('SIGTERM');
            const killTimer = setTimeout(() => processHandle.kill('SIGKILL'), 2000);
            try {
                await exited;
            } finally {
                clearTimeout(killTimer);
            }
        },
    };
}

test('stock proxy resumes a standalone SSE stream from Last-Event-ID', async () => {
    const server = new McpServer(
        { name: 'agent-pledge-replay-fixture', version: '1.0.0' },
        { capabilities: { logging: {} } },
    );
    const store = new RecordingEventStore();
    const upstream = new StreamableHTTPServerTransport({
        sessionIdGenerator: randomUUID,
        eventStore: store,
        enableJsonResponse: true,
        keepAliveMs: 100,
    });
    await server.connect(upstream);

    const upstreamGets = [];
    const app = createMcpExpressApp({ host });
    app.all('/mcp', async (req, res) => {
        if (req.method === 'GET') {
            upstreamGets.push({
                cursor: req.get('last-event-id') ?? null,
                session: req.get('mcp-session-id'),
            });
        }
        await upstream.handleRequest(req, res, req.body);
    });
    const listener = app.listen(0, host);
    const client = new Client({ name: 'agent-pledge-replay-client', version: '1.0.0' });
    let proxy;
    try {
        await once(listener, 'listening');
        proxy = launchProxy(`http://${host}:${listener.address().port}/mcp`);
        const clientGets = [];
        const messages = [];
        const errors = [];
        client.onerror = error => errors.push(error);
        client.setNotificationHandler(LoggingMessageNotificationSchema, async notification => {
            messages.push(notification.params.data);
        });

        const transport = new StreamableHTTPClientTransport(await proxy.endpoint(), {
            reconnectionOptions: {
                initialReconnectionDelay: 400,
                maxReconnectionDelay: 800,
                reconnectionDelayGrowFactor: 1,
                maxRetries: 3,
            },
            fetch: async (url, init) => {
                const response = await fetch(url, init);
                if (init?.method === 'GET') {
                    const headers = new Headers(init.headers);
                    clientGets.push({
                        cursor: headers.get('last-event-id'),
                        session: headers.get('mcp-session-id'),
                        status: response.status,
                        contentType: response.headers.get('content-type'),
                    });
                }
                return response;
            },
        });

        await client.connect(transport, requestOptions);
        const session = transport.sessionId;
        assert.ok(session);
        await waitFor(() => clientGets[0]?.status === 200, 'the first GET stream');
        await server.sendLoggingMessage({ level: 'info', data: 'before-disconnect' });
        await waitFor(() => messages.length, 'the first notification');
        assert.deepEqual(messages, ['before-disconnect']);
        const cursor = store.idForLog('before-disconnect');
        assert.ok(cursor);

        upstream.closeStandaloneSSEStream();
        await server.sendLoggingMessage({ level: 'info', data: 'while-disconnected' });
        const missed = store.idForLog('while-disconnected');
        assert.ok(missed);
        assert.deepEqual(upstreamGets, [{ cursor: null, session }]);
        assert.deepEqual(messages, ['before-disconnect']);

        await waitFor(() => messages.length >= 2, 'the replayed notification');
        assert.deepEqual(upstreamGets, [{ cursor: null, session }, { cursor, session }]);
        assert.equal(clientGets.length, 2);
        assert.equal(clientGets[1].cursor, cursor);
        assert.equal(clientGets[1].session, session);
        assert.equal(clientGets[1].status, 200);
        assert.match(clientGets[1].contentType, /^text\/event-stream/);
        assert.deepEqual(store.replays, [{ lastEventId: cursor, ids: [missed] }]);

        await server.sendLoggingMessage({ level: 'info', data: 'after-reconnect' });
        await waitFor(() => messages.length >= 3, 'a live notification on the resumed stream');
        await client.ping(requestOptions);
        assert.deepEqual(messages, ['before-disconnect', 'while-disconnected', 'after-reconnect']);
        assert.equal(clientGets.length, 2);
        assert.deepEqual(errors, []);
    } finally {
        await client.close();
        await proxy?.close();
        await server.close();
        listener.closeAllConnections();
        await new Promise(resolve => listener.close(resolve));
    }
});
