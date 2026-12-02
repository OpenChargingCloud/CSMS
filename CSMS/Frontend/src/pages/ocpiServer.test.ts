/**
 * The page of the OCPI server drawn, in a document of happy-dom, against a
 * stand-in CSMS: the server the EMSPs connect to, hosted on the station port -
 * its own route for the server, the station port's for the logins.
 */

import { anOCPPServer, asked, change, field, open, submit, until, type Asked } from '../../test/csms.ts';

import { strict as assert }  from 'node:assert';
import { describe, it }      from 'node:test';

const { ocpiServerPage } = await import('./ocpiServer.ts');


function ocpiServer(): Record<string, unknown> {
    const server = anOCPPServer();
    return {
        ...server,
        protocol:      'OCPI',
        versions:      [ '2.2.1', '2.1.1' ],
        sshSubsystem:  'ocpi@open.charging.cloud',
        subprotocols:  [ 'ocpi2.2.1', 'ocpi2.1.1' ],
        hostedOn:      'OCPP',
        hosts:         [],
        connected:     [ 'emsp-01' ],
        limits:        { ...server.limits, subprotocols: [ 'ocpi2.1.1', 'ocpi2.2.1' ] }
    };
}

function csms(one: Asked): unknown {

    if (one.path === '/configuration/ocpp-server/logins')
        return { enabled: 1, logins: [ {}, {} ], groups: [] };

    if (one.path === '/configuration/ocpi-server')
        return one.method === 'PUT' ? { ...ocpiServer(), ...(one.body as object) } : ocpiServer();

    return undefined;

}

const drawn = (root: HTMLElement) => root.querySelector('#message-server-connected') !== null;


describe('the page of the OCPI server', () => {

    it("is the EMSPs' server, hosted on the station port, its logins asked of the station port", async () => {

        const root = await open(ocpiServerPage, '/configuration/ocpi-server',
                                [ 'roaming:read', 'roaming:edit', 'stations:read' ], csms, drawn);

        assert.match(document.body.textContent ?? '',                                   /EMSPs that connect/);
        assert.match(root.querySelector('#message-server-protocol')?.textContent ?? '', /OCPI 2\.2\.1, 2\.1\.1/);
        assert.match(root.querySelector('#message-server-hosted')?.textContent ?? '',   /served on the port of OCPP/);
        assert.match(root.querySelector('#message-server-logins')?.textContent ?? '',   /1 of 2 EMSP\(s\) could sign in/);
        assert.deepEqual([ ...root.querySelectorAll('#message-server-connected li') ].map(item => item.textContent?.trim()), [ 'emsp-01' ]);

        assert.ok(asked.some(one => one.path === '/configuration/ocpp-server/logins'),  'the logins were not asked of the station port');
        assert.ok(!asked.some(one => one.path === '/configuration/ocpp-server'),         "the charging stations' server was asked");
        assert.ok(!asked.some(one => one.path.startsWith('/configuration/ocpi-server/')), 'logins were asked below the OCPI server');

        change(field(root, '#socket-form', 'subprotocol'), false);
        submit(root, '#socket-form');

        await until(() => asked.some(one => one.method === 'PUT'), 'the versions were not saved');

        assert.equal(asked.find(one => one.method === 'PUT')?.path, '/configuration/ocpi-server');

    });

    it('may be changed with a right to roaming, not with one to the charging stations', async () => {

        const root = await open(ocpiServerPage, '/configuration/ocpi-server',
                                [ 'roaming:read', 'stations:read', 'stations:edit' ], csms, drawn);

        assert.match(root.textContent ?? '', /may look at the server of the EMSPs/i);
        assert.ok(field(root, '#socket-form', 'subprotocol').disabled, 'the versions may be changed without a right to roaming');

    });

});
