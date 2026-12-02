import { messageServerPageOf } from '@node/connecting/pages/messageServer';
import { loginServer } from '@node/connecting/settings';
import type { Page } from '@node/router';


/**
 * The server the EMSPs connect to: OCPI, hosted on the port of the charging
 * stations - the page of every message server of WWCP_Node, at
 * "/configuration/ocpi-server", beside the one loginServer() names, which in
 * a CSMS is the charging stations' and stays so.
 *
 * Hosted, it has the station port's port, door and ways in: of its own only
 * the versions it offers, saved at its own route. Its logins and accepted
 * chains are the station port's, asked of that one's root and changed on its
 * pages - a right to roaming is no right to let a charging station in.
 * Whether it may be changed is a right to roaming, as its route asks.
 */
export const ocpiServerPage: Page = messageServerPageOf(() => ({
    ...loginServer(),
    root:              '/configuration/ocpi-server',
    page:              '/configuration/ocpi-server',
    loginsRoot:        loginServer().root,
    resource:          'roaming',
    login:             'EMSP',
    logins:            'EMSPs',
    who:               'an EMSP',
    example:           'emsp001',
    protocol:          'OCPI',
    securityProfiles:  false,
    sshChannels:       false,
    icon:              'fa-handshake',
    describedAs:       'EMSP 1'
}));
