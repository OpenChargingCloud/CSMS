/**
 * The charges under way, drawn in a document of happy-dom against a
 * stand-in CSMS: another tariff given to a charge once it was asked whether
 * to, a refusal said, a charge that cannot be given one, and no button for an
 * account that may only read.
 */

import { asked, open, until, type Asked } from '../../test/csms.ts';

import { strict as assert }  from 'node:assert';
import { describe, it }      from 'node:test';

import type { ChargesUnderWay, ChargeUnderWay } from '../api/client.ts';

const { chargesPage } = await import('./charges.ts');


let held:    ChargesUnderWay;
let answer:  'Accepted' | 'Rejected';

const aCharge: ChargeUnderWay = {
    station:        'cs001',
    evseId:         1,
    transactionId:  'T-1',
    paidBy:         'page',
    state:          'charging',
    started:        '2026-12-11T10:00:00Z',
    energyKWh:      4.2,
    costSoFar:      2.06,
    currency:       'EUR',
    tariffId:       'ADHOC',
    tariffVersion:  'ADHOC@1765000000',
    ocppVersion:    '2.1',
    connected:      true,
    canChange:      true,
    changes:        []
};

function aCSMS(): ChargesUnderWay {
    return {
        charges:  [ { ...aCharge },
                    { ...aCharge, station: 'cs016', transactionId: 'T-16', ocppVersion: '1.6', connected: false, canChange: false },
                    { ...aCharge, station: 'cs002', transactionId: 'T-2',  paidBy: 'ticket' } ],
        tariffs:  [ { id: 'ADHOC',   version: 'ADHOC@1765000000',  currency: 'EUR', adHoc: true,  prices: '0.49 EUR/kWh' },
                    { id: 'KULANZ',  version: 'KULANZ@1765000100', currency: 'EUR', adHoc: true,  prices: '0.29 EUR/kWh' },
                    { id: 'DOLLARS', version: 'DOLLARS@1765000200', currency: 'USD', adHoc: true, prices: '0.39 USD/kWh' } ]
    };
}

function csms({ method, path, body }: Asked): unknown {

    if (path === '/transactions' && method === 'GET')
        return held;

    if (path === '/transactions/cs001/T-1/tariff' && method === 'POST') {

        if (answer === 'Rejected')
            // As the CSMS answers it: why, in the description, and no error.
            return new Response(JSON.stringify({ taken: false, status: 'Rejected', description: "The station did not take the tariff 'KULANZ@1765000100'." }),
                                { status: 409, headers: { 'Content-Type': 'application/json' } });

        const tariffId = (body as { tariffId: string }).tariffId;

        held = { ...held, charges: held.charges.map(charge => charge.station !== 'cs001' ? charge : {
                     ...charge,
                     tariffId,
                     tariffVersion:  `${tariffId}@1765000100`,
                     changes:        [ { asked: '2026-12-11T10:30:00Z', why: 'operator', tariffId: `${tariffId}@1765000100`, accepted: '2026-12-11T10:30:01Z' } ]
                 }) };

        return { taken: true, status: 'Accepted', description: `The station took the tariff '${tariffId}@1765000100'.` };

    }

    return undefined;

}

const runner = [ 'stations:read', 'stations:run' ];


describe('the charges under way', () => {

    it('gives a charge another tariff of its currency, once it was asked whether to', async () => {

        held    = aCSMS();
        answer  = 'Accepted';

        const root = await open(chargesPage, '/charges', runner,
                                csms, root => root.querySelector('#charges tr[data-station="cs001"]') !== null);

        const row     = root.querySelector('#charges tr[data-station="cs001"]')!;
        const choice  = row.querySelector<HTMLSelectElement>('.charge-tariff')!;

        assert.deepEqual([ ...choice.options ].map(option => option.value), [ 'KULANZ' ], 'only another tariff, and only one in euros');

        const yes = window.confirm;

        try
        {

            window.confirm = () => false;
            row.querySelector<HTMLButtonElement>('.charge-change')!.click();
            assert.ok(!asked.some(one => one.method === 'POST'), 'given although it was not to be');

            window.confirm = () => true;
            row.querySelector<HTMLButtonElement>('.charge-change')!.click();

            await until(() => /took the tariff 'KULANZ/.test(root.querySelector('#charges-note')?.textContent ?? ''), 'it did not say the station took it');

        }
        finally
        {
            window.confirm = yes;
        }

        assert.deepEqual(asked.find(one => one.method === 'POST')!.body, { tariffId: 'KULANZ' });

        const changed = root.querySelector('#charges tr[data-station="cs001"]')!;
        assert.match(changed.textContent!, /KULANZ by hand/);
        assert.equal(changed.querySelector<HTMLElement>('.charge-changes code')!.title, 'KULANZ@1765000100', 'the version the station was given is behind the name');
        assert.doesNotMatch(changed.querySelector('.charge-changes .chip')!.textContent!, /2026/, 'the day the charge started is said again');
        assert.match(changed.querySelector<HTMLElement>('.charge-changes .chip span')!.title, /2026/, 'the whole moment is not behind the time');

    });

    it('says why a station refused, and gives nothing to a charge that cannot take a tariff', async () => {

        held    = aCSMS();
        answer  = 'Rejected';

        const root = await open(chargesPage, '/charges', runner,
                                csms, root => root.querySelector('#charges tr[data-station="cs016"]') !== null);

        const old = root.querySelector('#charges tr[data-station="cs016"] .charge-change') as HTMLButtonElement;

        assert.ok(old.disabled, 'a station that is not connected is offered a tariff');
        assert.match(old.title, /not connected/);

        const yes = window.confirm;

        try
        {
            window.confirm = () => true;
            root.querySelector<HTMLButtonElement>('#charges tr[data-station="cs001"] .charge-change')!.click();
            await until(() => /did not take/.test(root.querySelector('#charges-error')?.textContent ?? ''), 'it did not say the station refused');
        }
        finally
        {
            window.confirm = yes;
        }

        assert.match(root.querySelector('#charges tr[data-station="cs001"]')!.textContent!, /ADHOC/);

    });

    it('shows the charges, and no button, to an account that may only read', async () => {

        held = aCSMS();

        const root = await open(chargesPage, '/charges', [ 'stations:read' ],
                                csms, root => root.querySelector('#charges tr[data-station="cs001"]') !== null);

        assert.equal(root.querySelector('.charge-change'), null);
        assert.equal(root.querySelector('.charge-tariff'), null);
        assert.match(root.textContent!, /may look at the charges under way but not give one another tariff/);

    });

    it('says which charges were started with a charging ticket', async () => {

        held = aCSMS();

        const root = await open(chargesPage, '/charges', [ 'stations:read' ],
                                csms, root => root.querySelector('#charges tr[data-station="cs002"]') !== null);

        assert.match(root.querySelector('#charges tr[data-station="cs002"]')!.textContent!, /ticket/);
        assert.doesNotMatch(root.querySelector('#charges tr[data-station="cs001"]')!.textContent!, /ticket/);

    });

    it('says so where nothing runs', async () => {

        held = { charges: [], tariffs: [] };

        const root = await open(chargesPage, '/charges', runner,
                                csms, root => root.querySelector('#charges') !== null);

        assert.match(root.querySelector('#charges')!.textContent!, /No charge paid for on the payment page runs now/);

    });

});
