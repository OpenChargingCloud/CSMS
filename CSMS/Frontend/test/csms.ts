/*
 * A CSMS that is a stand-in for fetch, and a document of happy-dom
 * to draw a page into: what the pages' tests in src/pages/*.test.ts share.
 * What every kind's stand-in does is WWCP_Node's, @node/../test/node.ts; what
 * is here is the CSMS's own.
 *
 * Imported first, before a page: lit-html looks for the document as it is
 * loaded, and the pages load it.
 *
 *   import { open, ... } from '../../test/csms.ts';
 *   const { clientTrustPage } = await import('./clientTrust.ts');
 */

import { standIn } from '@node/../test/node.ts';

import type { OCPPServerConfiguration } from '../src/api/client.ts';

export * from '@node/../test/node.ts';

standIn({ name: 'CSMS', icon: 'fa-sitemap' });


/** The charging station server, as a CSMS that has just been set up has it. */
export function anOCPPServer(): OCPPServerConfiguration {
    return {
        protocol:                    'OCPP',
        versions:                    [ '2.1', '1.6' ],
        sshSubsystem:                'ocpp@open.charging.cloud',
        section:                     'webSocketServer',
        listener:                    'ocpp',
        enabled:                     false,
        address:                     null,
        port:                        8443,
        clientAuthentication:        [ 'httpAuthWithoutTLS', 'httpAuthOverTLS', 'tlsClientCertificate' ],
        subprotocols:                [ 'ocpp2.1' ],
        reachableAs:                 [ 'csms001.example.org' ],
        minTLSVersion:               '1.2',
        checkCertificateRevocation:  false,
        maxConnections:              100,
        pingEverySeconds:            60,
        http3:                       false,
        logging:                     { connections: true, authentication: true, messages: false, payloads: false,
                                       payloadsUntil: null, payloadsNow: false, pings: false },
        ssh:                         { enabled: false, subprotocols: null, maxMessageSize: 67108864, pingEverySeconds: 30,
                                       subsystem: 'ocpp@open.charging.cloud',
                                       state: { served: false, sshServer: true, port: 22, url: 'ssh://csms001.example.org:22',
                                                hostKey: 'ssh-ed25519 SHA256:bm90IGEgcmVhbCBrZXkgYXQgYWxsLCBqdXN0IGZvcg',
                                                connections: 0, stationsWithAKey: 0 } },
        state:                       { running: false, tls: false, url: 'wss://csms001.example.org:8443', http3Port: null, http3Problem: null, connections: 0,
                                       webSocketLogins: 0, trustedChains: 1, hasCertificate: false, ssh: false, sshPort: 22, waitingForARestart: [] },
        limits:                      { subprotocols: [ 'ocpp1.6', 'ocpp2.0.1', 'ocpp2.1' ], clientAuthentication: [ 'httpAuthWithoutTLS', 'httpAuthOverTLS', 'tlsClientCertificate' ],
                                       tlsVersions: [ '1.2', '1.3' ], maxConnections: 1000, maxReachableAs: 8,
                                       minPingEverySeconds: 5, maxPingEverySeconds: 3600,
                                       suggestedPayloadWindowSeconds: 3600 },
        connected:                   [],
        hosts:                       [ 'OCPI' ],
        file:                        'ocppServer.json'
    };
}
