/**
 * The rules the web payment page decides by, asked directly.
 *
 * Run with `npm test`. What is pinned: that the code never stays in the
 * address bar, that an answer the page does not understand is never sold on,
 * and that a price says what is paid.
 */

import { strict as assert } from 'node:assert';
import { describe, it }     from 'node:test';

import { addressAfter,
         altTextOf,
         answerOf,
         clockTime,
         conditionsOf,
         languageOf,
         money,
         priceLine,
         routeOf,
         vocabularyOf,
         type Price,
         type Tariff } from './pay-rules.ts';

const tariff: Tariff = {
    id:           'ADHOC',
    currency:     'EUR',
    taxIncluded:  'yes',
    timeZone:     'Europe/Berlin',
    now:          [],
    nextChange:   null,
    elements:     [],
    minPrice:     null,
    maxPrice:     null,
    altText:      [ { language: 'en', text: 'Cheaper at night' }, { language: 'de', text: 'Nachts günstiger' } ],
    altURL:       null,
    lastUpdated:  '2026-12-01T00:00:00Z'
};

const energy: Price = { dimension: 'ENERGY', unit: 'kWh', price: 0.49, vat: 19, gross: 0.49, stepSize: 1, conditional: false };

describe('routeOf', () => {

    it('reads a scanned code', () => {
        assert.deepEqual(routeOf('/p/DE*GEF*S1/2', '?totp=abc123'),
                         { kind: 'check', payId: 'DE*GEF*S1', evseId: '2', totp: 'abc123' });
    });

    it('reads a session', () => {
        assert.deepEqual(routeOf('/s/xyz', ''), { kind: 'session', id: 'xyz' });
    });

    it('has nothing to ask without a code', () => {
        assert.deepEqual(routeOf('/p/S1/1', ''),           { kind: 'nothing' });
        assert.deepEqual(routeOf('/p/S1/1', '?totp=  '),   { kind: 'nothing' });
        assert.deepEqual(routeOf('/',       ''),           { kind: 'nothing' });
        assert.deepEqual(routeOf('/p/S1',   '?totp=a'),    { kind: 'nothing' });
        assert.deepEqual(routeOf('/p/%E0%A4%A/1', '?totp=a'), { kind: 'nothing' });
    });

});

describe('addressAfter', () => {

    const route = { kind: 'check', payId: 'S1', evseId: '1', totp: 'secret' } as const;

    it('moves to the session once a code is good', () => {
        const view = answerOf({ ok: true, session: 'abc', tariff, evse: { id: '1', evseId: null, status: 'AVAILABLE' } });
        assert.equal(addressAfter(route, view), '/s/abc');
    });

    it('drops the code when it is refused', () => {
        const address = addressAfter(route, { ok: false, reason: 'invalid' });
        assert.equal(address, '/p/S1/1');
        assert.ok(!address!.includes('secret'));
    });

});

describe('answerOf', () => {

    it('takes a refusal it knows', () => {
        assert.deepEqual(answerOf({ ok: false, reason: 'occupied' }), { ok: false, reason: 'occupied' });
    });

    it('calls a refusal it does not know invalid', () => {
        assert.deepEqual(answerOf({ ok: false, reason: 'somethingNew' }), { ok: false, reason: 'invalid' });
    });

    it('sells nothing on an answer it cannot read', () => {
        assert.deepEqual(answerOf({ ok: true }),   { ok: false, reason: 'unreachable' });
        assert.deepEqual(answerOf(null),           { ok: false, reason: 'unreachable' });
        assert.deepEqual(answerOf('<html>'),       { ok: false, reason: 'unreachable' });
    });

});

describe('languageOf', () => {

    it('speaks German to a German phone and English to the rest', () => {
        assert.equal(languageOf([ 'de-AT', 'en' ]), 'de');
        assert.equal(languageOf([ 'fr-FR', 'de' ]), 'de');
        assert.equal(languageOf([ 'en-US', 'de' ]), 'en');
        assert.equal(languageOf([ 'fr' ]),          'en');
        assert.equal(languageOf([]),                'en');
    });

});

describe('prices', () => {

    it('keeps the decimals a tariff has', () => {
        assert.equal(money(0.4899, 'EUR', 'en'), '€0.4899');
        assert.equal(money(3,      'EUR', 'en'), '€3.00');
    });

    it('survives a currency it does not know', () => {
        assert.equal(money(1.5, 'XYZQ', 'en'), '1.50 XYZQ');
    });

    it('says what is paid, VAT and all', () => {
        const words = vocabularyOf('en');
        assert.deepEqual(priceLine(energy, tariff, words, 'en'), { amount: '€0.49', unit: 'per kWh', note: '' });

        const net = { ...tariff, taxIncluded: 'no' as const };
        assert.deepEqual(priceLine({ ...energy, gross: 0.5831 }, net, words, 'en'),
                         { amount: '€0.5831', unit: 'per kWh', note: 'incl. 19 % VAT' });
        assert.deepEqual(priceLine({ ...energy, vat: null, gross: null }, net, words, 'en'),
                         { amount: '€0.49', unit: 'per kWh', note: 'plus VAT' });
        assert.equal(priceLine({ ...energy, conditional: true }, tariff, words, 'en').note, 'depends on the car');
    });

    it('words the conditions of an element', () => {
        const words = vocabularyOf('de');
        assert.equal(conditionsOf(null, words), '');
        assert.equal(conditionsOf({ daysOfWeek: [ 'MONDAY', 'FRIDAY' ], startTime: '08:00', endTime: '18:00' }, words),
                     'Mo, Fr · 08:00–18:00');
        assert.equal(conditionsOf({ minPowerKW: 50 }, words), 'ab 50 kW');
    });

    it('tells the time of the charging point, not of the phone', () => {
        assert.equal(clockTime('2026-12-06T17:00:00Z', 'Europe/Berlin', 'de'), '18:00');
        assert.equal(clockTime('not a time',           'Europe/Berlin', 'de'), 'not a time');
    });

    it('uses the tariff\'s own words in the phone\'s language', () => {
        assert.equal(altTextOf(tariff, 'de'), 'Nachts günstiger');
        assert.equal(altTextOf({ ...tariff, altText: [] }, 'de'), null);
    });

});
