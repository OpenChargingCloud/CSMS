import './styles/app.scss';

// FontAwesome: the CSS ends up in the extracted stylesheet, the referenced
// font files become hashed assets below /assets/.
import '@fortawesome/fontawesome-free/css/fontawesome.css';
import '@fortawesome/fontawesome-free/css/solid.css';

import { toURL } from '@node/basePath';
import { movedTo, nodeMenu, startNode } from '@node/start';
import { html } from '@node/view';

import { configurationPage }      from './pages/configuration';
import { stationLoginsPage }      from './pages/stationLogins';
import { clientTrustPage }        from './pages/clientTrust';
import { certificateSigningPage } from './pages/certificateSigning';
import { stationRootsPage } from './pages/stationRoots';
import { ocpiPage }               from './pages/ocpi';
import { ocpiServerPage }         from './pages/ocpiServer';
import { partnersPage }           from './pages/partners';
import { locationsPage }          from './pages/locations';
import { roamingDataPages }       from './pages/roamingData';
import { chargesPage }            from './pages/charges';

import { connectionsPage }        from '@ocpp/pages/connections';
import { ocppServerPage }         from '@ocpp/pages/ocppServer';
import { ocppLogMenuEntry, ocppLogPage } from '@ocpp/pages/ocppLog';
import { commissioningPage }      from '@ocpp/pages/commissioning';
import { setConnectionsResource, setNodeNoun, setNodeTraits } from '@ocpp/settings';

// The charging stations and local controllers this CSMS connects to - the ones that
// cannot connect to it - are connections, drawn by the pages a charging station
// draws its own with. Here whoever may read or change the charging stations
// may read or change them; the pages speak of a CSMS, which is one OCPP node,
// is connected to itself, by its charging stations, and connects to what is below it.
setConnectionsResource('stations');
setNodeNoun('CSMS');
setNodeTraits({ oneNodePerOCPPVersion: false, isConnectedTo: true, connectsDown: true });

// What a CSMS has pages for beside what every node has: the server its
// charging stations connect to, and its side of OCPI - who it is to its
// roaming partners, the partners, the locations it publishes and what travels
// between them. The sign-in, the log, the name servers, the time servers, the
// certificate store, the frame and following the log while somebody is signed
// in are every node's - see WWCP_Node's start.ts.
startNode({

    name:  'CSMS',
    icon:  'fa-sitemap',

    menu: [
        nodeMenu.configuration([
            nodeMenu.dns,
            nodeMenu.nts,
            nodeMenu.ssh,
            { ...nodeMenu.certificates,                         label: 'Certificate store',   icon: 'fa-vault'                                                  },
            nodeMenu.identities,
            nodeMenu.serverIdentities,
            { path: '/configuration/ocpp-server',               label: 'Charging stations',   icon: 'fa-charging-station',  permission: [ 'stations:read' ]     },
            { path: '/configuration/ocpp-server/logins',        label: 'WebSocket logins',    icon: 'fa-users-gear',        permission: [ 'stations:read' ]     },
            // The charging stations and local controllers this CSMS connects to
            // and, on a tab of the same page, what it signs in with there.
            // The keys and certificates it holds up have no page here: they
            // are TLS identities of the certificate store, on Identities.
            { path: '/configuration/connections',               label: 'Connections',         icon: 'fa-network-wired',     permission: [ 'stations:read' ]     },
            { path: '/configuration/ocpp-server/trust',         label: 'Accepted chains',     icon: 'fa-user-shield',       permission: [ 'certificates:read' ] },
            { path: '/configuration/commissioning',             label: 'Commissioning',       icon: 'fa-screwdriver-wrench', permission: [ 'commissioning:read' ] },
            { path: '/configuration/ocpp-server/signing',       label: 'Certificate signing', icon: 'fa-file-signature',    permission: [ 'stations:read' ]     },
            { path: '/configuration/ocpp-server/roots',         label: 'Station roots',       icon: 'fa-anchor',            permission: [ 'stations:read' ]     },
            { path: '/configuration/ocpi',                      label: 'OCPI',                icon: 'fa-plug',              permission: [ 'roaming:read' ]      },
            { path: '/configuration/ocpi-server',               label: 'EMSPs that connect',  icon: 'fa-plug-circle-check', permission: [ 'roaming:read' ]      },
            { path: '/configuration/ocpi/partners',             label: 'Roaming partners',    icon: 'fa-handshake',         permission: [ 'roaming:read' ]      },
            { path: '/configuration/ocpi/locations',            label: 'Locations',           icon: 'fa-map-location-dot',  permission: [ 'locations:read' ]    }
        ]),
        // The charges paid for on the payment page that run, and another
        // tariff for one of them.
        { path: '/charges',  label: 'Charges under way',  icon: 'fa-bolt',  permission: [ 'stations:read' ] },
        {
            path:        '/roaming',
            label:       'Roaming data',
            icon:        'fa-database',
            permission:  [ 'roaming:read' ],
            children:    [
                { path: '/roaming/tokens',    label: 'Tokens',                 icon: 'fa-id-card',       permission: [ 'roaming:read' ] },
                { path: '/roaming/tariffs',   label: 'Tariffs',                icon: 'fa-tags',          permission: [ 'roaming:read' ] },
                { path: '/roaming/sessions',  label: 'Charging sessions',      icon: 'fa-bolt',          permission: [ 'roaming:read' ] },
                { path: '/roaming/cdrs',      label: 'Charge detail records',  icon: 'fa-file-invoice',  permission: [ 'roaming:read' ] }
            ]
        },
        // Every OCPP message this node sent and received.
        ocppLogMenuEntry,
        nodeMenu.logs
    ],

    // "Certificate store", as it has been called here since the charging
    // station server had a page of certificates of its own - its server keys
    // are TLS server identities of the store now, on Server identities. And
    // what it believes beside the TLS roots every node keeps: the roots of
    // ISO 15118.
    // Not a client root, which a CSMS does not keep: the words under what it
    // believes link to the authorities its charging stations are vouched for
    // by instead.
    certificates: {
        title:  'Certificate store',
        hints:  {
            believes:  html`
                Trust anchors. Every switched-on root of a kind is believed at once. A TLS root kept for the
                name servers or the time servers is what a server of theirs may chain to beside the roots
                this machine trusts; the roots of ISO 15118 are the V2G root the charging stations'
                certificates chain to, and the roots of the contracts and the vehicles charged here.
                Not the authorities a charging station connecting here may be vouched for by, which have a
                page of their own: <a href="${toURL('/configuration/ocpp-server/trust')}">Accepted chains</a>.
            `,
            presents:  html`
                Who this CSMS is as a client in TLS, with its private key. Not the key the charging station
                server shows the stations, which is a server identity:
                <a href="${toURL('/configuration/server-identities')}">Server identities</a>.
            `
        },

        // The station port's server keys, on Server identities: offered there
        // before it has one.
        serverKeyListeners: [ 'ocpp' ]

    },

    // "/" is every node's: the first page of the menu the person signed in may
    // open - the configuration for whoever may read it, and the roaming data,
    // say, for an account that may read only that, where the configuration's
    // own page had answered 403 (found by the charging station and the
    // gateway).
    pages: {

        '/ocpp-log':                                ocppLogPage,

        '/configuration':                           configurationPage,

        '/configuration/ocpp-server':               ocppServerPage,
        '/configuration/ocpp-server/logins':        stationLoginsPage,
        // Where what the station port presents was while it had a store and
        // a page of its own.
        '/configuration/ocpp-server/certificates':  movedTo('/configuration/server-identities', 'Server identities'),
        '/configuration/ocpp-server/trust':         clientTrustPage,
        '/configuration/commissioning':             commissioningPage,
        '/configuration/ocpp-server/signing':       certificateSigningPage,
        '/configuration/ocpp-server/roots':         stationRootsPage,

        '/configuration/connections':               connectionsPage,

        '/configuration/ocpi':                      ocpiPage,
        '/configuration/ocpi-server':               ocpiServerPage,
        '/configuration/ocpi/partners':             partnersPage,
        '/configuration/ocpi/locations':            locationsPage,

        '/charges':                                 chargesPage,

        '/roaming':                                 roamingDataPages.tokens,
        '/roaming/tokens':                          roamingDataPages.tokens,
        '/roaming/tariffs':                         roamingDataPages.tariffs,
        '/roaming/sessions':                        roamingDataPages.sessions,
        '/roaming/cdrs':                            roamingDataPages.cdrs

    }

});
