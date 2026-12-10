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
         perMinute,
         priceLine,
         rateOf,
         receiptFileURL,
         receiptLine,
         refreshAfter_ms,
         returnLink,
         routeOf,
         verdictOf,
         vocabularyOf,
         type Price,
         type SettlementLine,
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

    it('reads the key of the link it offered, from the fragment alone', () => {
        assert.deepEqual(routeOf('/s/xyz', '', '#key=abc-_1'), { kind: 'session', id: 'xyz', key: 'abc-_1' });
        assert.deepEqual(routeOf('/s/xyz', '?key=abc', ''),    { kind: 'session', id: 'xyz' });
    });

    it('reads the page of the test payment provider', () => {
        assert.deepEqual(routeOf('/fakepsp/p1', ''), { kind: 'fakePSP', payment: 'p1' });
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

describe('the charge', () => {

    it('offers a link that brings the stop button back', () => {
        const link = returnLink('https://pay.example.org', 'a b', 'k/1');
        assert.equal(link, 'https://pay.example.org/s/a%20b#key=k%2F1');
        assert.deepEqual(routeOf(new URL(link).pathname, '', new URL(link).hash), { kind: 'session', id: 'a b', key: 'k/1' });
    });

    it('asks quickly while things happen, and not at all once they are over', () => {
        assert.equal(refreshAfter_ms('paying'),   2_000);
        assert.equal(refreshAfter_ms('charging'), 5_000);
        assert.equal(refreshAfter_ms('ended'),    null);
        assert.equal(refreshAfter_ms('failed'),   null);
    });

    it('knows the refusals of paying and stopping', () => {
        for (const reason of [ 'busy', 'used', 'noPayment', 'notYours', 'notNow' ])
            assert.deepEqual(answerOf({ ok: false, reason }), { ok: false, reason });
    });

    it('has words for every refusal and failure, in both languages', () => {
        for (const language of [ 'de', 'en' ] as const) {
            const words = vocabularyOf(language);
            for (const said of Object.values(words.refusals))
                assert.ok(said.headline.length > 0 && said.text.length > 0);
            for (const failure of [ 'declined', 'timeout', 'refused', 'offline' ] as const)
                assert.ok(words.failures[failure].length > 0);
        }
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


describe('the receipt', () => {

    const energy: SettlementLine = { dimension: 'ENERGY', element: 0, unit: 'kWh', quantity: 20, used: 20, unitPrice: 0.49, vatRate: 19, net: 8.24, vat: 1.56, gross: 9.8 };

    it('says how much of what, at which price, and what was paid', () => {
        const line = receiptLine(energy, 'EUR', vocabularyOf('de'), 'de');
        assert.equal(line.label,  'Energie');
        assert.match(line.quantity, /^20 kWh × 0,49\s€$/);
        assert.match(line.amount,   /^9,80\s€$/);
    });

    it('counts time in minutes, step sizes included', () => {
        const line = receiptLine({ ...energy, dimension: 'PARKING_TIME', unit: 'h', quantity: 0.75, used: 0.7, unitPrice: 6, gross: 4.5 }, 'EUR', vocabularyOf('en'), 'en');
        assert.equal(line.label, 'Parking time');
        assert.match(line.quantity, /^45 min × €0\.10\/min$/);
    });

    it('names a fee once a charge, and the least and most a tariff costs, without a quantity', () => {
        for (const dimension of [ 'FLAT', 'MIN_PRICE', 'MAX_PRICE' ]) {
            const line = receiptLine({ ...energy, dimension, unit: 'session', quantity: 1, used: 1 }, 'EUR', vocabularyOf('de'), 'de');
            assert.notEqual(line.label, dimension);
            assert.equal(line.quantity, '');
        }
    });

    it('says where the lower price was billed because the meter signed nothing at a change', () => {
        assert.match(vocabularyOf('de').billingError, /niedrigeren Preis/);
        assert.match(vocabularyOf('en').billingError, /lower price/);
    });

    it('writes a VAT rate as the language of the phone does', () => {
        assert.equal(rateOf(19,  'de'), '19');
        assert.equal(rateOf(5.5, 'de'), '5,5');
        assert.equal(rateOf(5.5, 'en'), '5.5');
    });

    it('has words for every way taking the money can stand, in both languages', () => {
        for (const language of [ 'de', 'en' ] as const)
            for (const state of [ 'pending', 'captured', 'released', 'failed' ] as const)
                assert.ok(vocabularyOf(language).captureStates[state]);
    });

});


describe('time is priced per minute', () => {

    it('turns the hourly price of OCPI into one per minute', () => {
        assert.equal(perMinute(6,    true),  0.1);
        assert.equal(perMinute(2.5,  true),  0.0417);
        assert.equal(perMinute(0.49, false), 0.49);
    });

    it('says so on the price line', () => {
        const price: Price = { dimension: 'TIME', unit: 'h', price: 5.04, vat: 19, gross: 6, stepSize: 60, conditional: false };
        const line  = priceLine(price, tariff, vocabularyOf('de'), 'de');
        assert.match(line.amount, /^0,10\s€$/);
        assert.equal(line.unit,   'pro Minute');
    });

});


describe('what the meter signed', () => {

    it('says valid only where every value verified', () => {
        assert.equal(verdictOf('ValidSignature'),    'valid');
        assert.equal(verdictOf('InvalidSignature'),  'invalid');
        assert.equal(verdictOf('InvalidStopValue'),  'invalid');
    });

    it('says signed, but to be checked with the key on the meter, where the station sent none', () => {
        assert.equal(verdictOf('PublicKeyNotFound'), 'noKey');
        assert.match(vocabularyOf('de').verdicts.noKey(''), /Zähler/);
    });

    it('never says valid of what it could not read', () => {
        for (const status of [ 'Unvalidated', 'UnknownSessionFormat', 'Unreadable: boom', '' ])
            assert.equal(verdictOf(status), 'unchecked');
    });

    it('names the status of ChargyCore where the signature is not valid', () => {
        assert.match(vocabularyOf('en').verdicts.invalid('InvalidSignature'), /InvalidSignature/);
    });

    it('links both files below the payment API', () => {
        assert.equal(receiptFileURL('/api', 'a b', 'ocmf'),   '/api/sessions/a%20b/receipt/ocmf');
        assert.equal(receiptFileURL('/api', 'S1',  'chargy'), '/api/sessions/S1/receipt/chargy');
    });

});
