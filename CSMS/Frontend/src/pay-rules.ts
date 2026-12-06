/**
 * What the payment page decides, as opposed to what it draws: which address
 * it was opened at, which language it speaks, and how a price, a condition and
 * a refusal are put into words. Kept apart from pay.ts so that it can be asked
 * directly - see pay-rules.test.ts.
 */

// ---------------------------------------------------------------------------
// What the CSMS answers - see CSMS.WebPayments.cs and AdHocTariff.cs
// ---------------------------------------------------------------------------

/** Why no charge can be sold here now. */
export type Reason =
    | 'expired' | 'invalid' | 'occupied' | 'outOfOrder' | 'offline'
    | 'reserved' | 'noPrice' | 'tooMany' | 'gone'
    // Not the CSMS's: the page could not reach it, or did not understand it.
    | 'unreachable';

/** One price of a tariff element, in its unit. */
export interface Price {
    dimension:    'ENERGY' | 'TIME' | 'FLAT' | 'PARKING_TIME' | string;
    unit:         'kWh' | 'h' | 'session' | string;
    price:        number;
    vat:          number | null;
    /** What is paid, VAT included; null where the tariff does not say. */
    gross:        number | null;
    stepSize:     number;
    /** Applies only to some cars: it depends on power or current. */
    conditional:  boolean;
}

/** What an element of a tariff depends on. Every field is optional. */
export interface Restrictions {
    startTime?:           string;
    endTime?:             string;
    startDate?:           string;
    endDate?:             string;
    daysOfWeek?:          string[];
    minKWh?:              number;
    maxKWh?:              number;
    minPowerKW?:          number;
    maxPowerKW?:          number;
    minCurrentA?:         number;
    maxCurrentA?:         number;
    minDurationMinutes?:  number;
    maxDurationMinutes?:  number;
    reservation?:         boolean;
}

export interface Tariff {
    id:           string;
    currency:     string;
    taxIncluded:  'yes' | 'no' | 'na';
    timeZone:     string;
    /** The prices that apply to a charge started now. */
    now:          Price[];
    nextChange:   string | null;
    elements:     { prices: Price[]; restrictions: Restrictions | null; appliesNow: boolean }[];
    minPrice:     { exclVat: number; inclVat: number | null } | null;
    maxPrice:     { exclVat: number; inclVat: number | null } | null;
    altText:      { language: string; text: string }[];
    altURL:       string | null;
    lastUpdated:  string;
}

/** The EVSE a good code was scanned at, and what a charge there costs. */
export interface ChargingView {
    ok:          true;
    session:     string;
    state:       string;
    validUntil:  string;
    station: {
        payId:     string;
        operator:  string | null;
        location:  { name: string | null; address: string; postalCode: string | null; city: string; country: string } | null;
    };
    evse: {
        id:      string;
        evseId:  string | null;
        status:  string;
    };
    tariff:   Tariff;
    payment:  { available: boolean };
}

export interface Refusal {
    ok:                  false;
    reason:              Reason;
    retryAfterSeconds?:  number;
}

export type Answer = ChargingView | Refusal;

const reasons: ReadonlySet<string> = new Set<Reason>([
    'expired', 'invalid', 'occupied', 'outOfOrder', 'offline',
    'reserved', 'noPrice', 'tooMany', 'gone', 'unreachable'
]);

/**
 * An answer of the CSMS as the page can use it. Anything it cannot read is
 * a refusal it says it could not reach the CSMS with: a half-understood
 * answer is not one to sell a charge on.
 */
export function answerOf(json: unknown): Answer {

    if (typeof json === 'object' && json !== null) {

        const answer = json as Record<string, unknown>;

        if (answer['ok'] === true &&
            typeof answer['session'] === 'string' &&
            typeof answer['tariff']  === 'object' && answer['tariff'] !== null &&
            typeof answer['evse']    === 'object' && answer['evse']   !== null)
            return json as ChargingView;

        if (answer['ok'] === false && typeof answer['reason'] === 'string')
            return reasons.has(answer['reason'])
                       ? json as Refusal
                       // A reason this page does not know yet: one it does.
                       : { ok: false, reason: 'invalid' };

    }

    return { ok: false, reason: 'unreachable' };

}

// ---------------------------------------------------------------------------
// Where the page was opened
// ---------------------------------------------------------------------------

export type Route =
    | { kind: 'check';    payId: string; evseId: string; totp: string }
    | { kind: 'session';  id: string }
    | { kind: 'nothing' };

/**
 * The address the page was opened at: a scanned code - /p/{payId}/{evseId}
 * ?totp=... - or, once that has been answered, the session it opened -
 * /s/{id}. A scanned address without a code is nothing: there is nothing to
 * ask the CSMS about.
 */
export function routeOf(pathname: string, search: string): Route {

    const segments = pathname.split('/').filter(segment => segment.length > 0).map(safeDecode);

    if (segments.length === 3 && segments[0] === 'p') {

        const totp = new URLSearchParams(search).get('totp')?.trim() ?? '';

        if (segments[1]!.length > 0 && segments[2]!.length > 0 && totp.length > 0)
            return { kind: 'check', payId: segments[1]!, evseId: segments[2]!, totp };

    }

    if (segments.length === 2 && segments[0] === 's' && segments[1]!.length > 0)
        return { kind: 'session', id: segments[1]! };

    return { kind: 'nothing' };

}

function safeDecode(segment: string): string {
    try {
        return decodeURIComponent(segment);
    }
    catch {
        return '';
    }
}

/** Where the page's address goes once the CSMS has answered: never back to the code. */
export function addressAfter(route: Route, answer: Answer): string | null {

    if (answer.ok)
        return `/s/${encodeURIComponent(answer.session)}`;

    if (route.kind === 'check')
        return `/p/${encodeURIComponent(route.payId)}/${encodeURIComponent(route.evseId)}`;

    return null;

}

// ---------------------------------------------------------------------------
// Words
// ---------------------------------------------------------------------------

export type Language = 'de' | 'en';

/** German where the phone prefers it, English for everybody else. */
export function languageOf(preferred: readonly string[]): Language {

    for (const tag of preferred) {
        const primary = tag.toLowerCase().split('-')[0];
        if (primary === 'de') return 'de';
        if (primary === 'en') return 'en';
    }

    return 'en';

}

export interface Vocabulary {
    title:            string;
    asking:           string;
    refusals:         Record<Reason, { headline: string; text: string }>;
    tryAgainIn:       (seconds: number) => string;
    scanAgain:        string;
    noCode:           string;
    chargingPoint:    string;
    operator:         string;
    status:           Record<string, string>;
    priceNow:         string;
    perUnit:          Record<string, string>;
    dimension:        Record<string, string>;
    plusVat:          string;
    vatIncluded:      (vat: number) => string;
    dependsOnTheCar:  string;
    nextChange:       (time: string) => string;
    allPrices:        string;
    appliesNow:       string;
    minPrice:         (amount: string) => string;
    maxPrice:         (amount: string) => string;
    moreAboutPrices:  string;
    paymentSoon:      string;
    validUntil:       (time: string) => string;
    days:             Record<string, string>;
    from:             (what: string) => string;
    until:            (what: string) => string;
    withReservation:  string;
}

const de: Vocabulary = {
    title:            'Laden und bezahlen',
    asking:           'Einen Moment, der Ladepunkt wird geprüft …',
    refusals: {
        expired:      { headline: 'Der Code ist abgelaufen',          text: 'Bitte scanne den QR-Code am Ladepunkt noch einmal.' },
        invalid:      { headline: 'Das geht so nicht',                text: 'Dieser Code passt zu keinem Ladepunkt. Bitte scanne den QR-Code am Ladepunkt noch einmal.' },
        occupied:     { headline: 'Der Ladepunkt ist belegt',         text: 'Hier lädt gerade schon jemand. Vielleicht ist ein anderer Ladepunkt frei?' },
        outOfOrder:   { headline: 'Der Ladepunkt ist außer Betrieb',  text: 'Hier kann gerade nicht geladen werden. Vielleicht ist ein anderer Ladepunkt frei?' },
        offline:      { headline: 'Die Ladestation ist nicht erreichbar', text: 'Die Ladestation hat gerade keine Verbindung. Bitte versuche es gleich noch einmal.' },
        reserved:     { headline: 'Der Ladepunkt ist reserviert',     text: 'Dieser Ladepunkt wird gerade für jemand anderen freigehalten.' },
        noPrice:      { headline: 'Kein Preis hinterlegt',            text: 'Für diesen Ladepunkt ist gerade kein Preis bekannt - ohne Preis wird nichts verkauft.' },
        tooMany:      { headline: 'Zu viele Versuche',                text: 'Bitte warte einen Moment.' },
        gone:         { headline: 'Die Sitzung ist abgelaufen',       text: 'Bitte scanne den QR-Code am Ladepunkt noch einmal.' },
        unreachable:  { headline: 'Keine Verbindung',                 text: 'Der Server antwortet gerade nicht. Bitte versuche es gleich noch einmal.' }
    },
    tryAgainIn:       seconds => `Neuer Versuch in ${seconds} s möglich.`,
    scanAgain:        'QR-Code erneut scannen',
    noCode:           'Diese Seite wird über den QR-Code an einem Ladepunkt geöffnet.',
    chargingPoint:    'Ladepunkt',
    operator:         'Betreiber',
    status: {
        AVAILABLE:    'frei',
        CHARGING:     'belegt',
        BLOCKED:      'blockiert',
        RESERVED:     'reserviert',
        INOPERATIVE:  'außer Betrieb',
        OUTOFORDER:   'außer Betrieb',
        UNKNOWN:      'unbekannt'
    },
    priceNow:         'Preis bei Ladebeginn jetzt',
    perUnit:          { kWh: 'pro kWh', h: 'pro Stunde', session: 'pro Ladevorgang' },
    dimension:        { ENERGY: 'Energie', TIME: 'Ladezeit', FLAT: 'Grundpreis', PARKING_TIME: 'Standzeit' },
    plusVat:          'zzgl. MwSt.',
    vatIncluded:      vat => `inkl. ${vat} % MwSt.`,
    dependsOnTheCar:  'abhängig vom Fahrzeug',
    nextChange:       time => `Der Preis ändert sich um ${time}.`,
    allPrices:        'Alle Preise dieses Tarifs',
    appliesNow:       'gilt jetzt',
    minPrice:         amount => `Mindestens ${amount}`,
    maxPrice:         amount => `Höchstens ${amount}`,
    moreAboutPrices:  'Mehr zu den Preisen',
    paymentSoon:      'Bezahlen ist hier noch nicht möglich - diese Seite zeigt vorerst nur Ladepunkt und Preis.',
    validUntil:       time => `Diese Seite gilt bis ${time}.`,
    days:             { MONDAY: 'Mo', TUESDAY: 'Di', WEDNESDAY: 'Mi', THURSDAY: 'Do', FRIDAY: 'Fr', SATURDAY: 'Sa', SUNDAY: 'So' },
    from:             what => `ab ${what}`,
    until:            what => `bis ${what}`,
    withReservation:  'bei Reservierung'
};

const en: Vocabulary = {
    title:            'Charge and pay',
    asking:           'One moment, checking the charging point …',
    refusals: {
        expired:      { headline: 'The code has expired',               text: 'Please scan the QR code at the charging point again.' },
        invalid:      { headline: 'That does not work',                 text: 'This code belongs to no charging point. Please scan the QR code at the charging point again.' },
        occupied:     { headline: 'The charging point is in use',       text: 'Somebody is charging here already. Perhaps another charging point is free?' },
        outOfOrder:   { headline: 'The charging point is out of order', text: 'No charging is possible here right now. Perhaps another charging point is free?' },
        offline:      { headline: 'The charging station cannot be reached', text: 'The charging station has no connection right now. Please try again in a moment.' },
        reserved:     { headline: 'The charging point is reserved',     text: 'This charging point is being kept free for somebody else.' },
        noPrice:      { headline: 'No price known',                     text: 'There is no price for this charging point right now - and nothing is sold without one.' },
        tooMany:      { headline: 'Too many attempts',                  text: 'Please wait a moment.' },
        gone:         { headline: 'The session has expired',            text: 'Please scan the QR code at the charging point again.' },
        unreachable:  { headline: 'No connection',                      text: 'The server does not answer right now. Please try again in a moment.' }
    },
    tryAgainIn:       seconds => `You can try again in ${seconds} s.`,
    scanAgain:        'Scan the QR code again',
    noCode:           'This page is opened through the QR code at a charging point.',
    chargingPoint:    'Charging point',
    operator:         'Operator',
    status: {
        AVAILABLE:    'free',
        CHARGING:     'in use',
        BLOCKED:      'blocked',
        RESERVED:     'reserved',
        INOPERATIVE:  'out of order',
        OUTOFORDER:   'out of order',
        UNKNOWN:      'unknown'
    },
    priceNow:         'Price for a charge started now',
    perUnit:          { kWh: 'per kWh', h: 'per hour', session: 'per charge' },
    dimension:        { ENERGY: 'Energy', TIME: 'Charging time', FLAT: 'Flat fee', PARKING_TIME: 'Parking time' },
    plusVat:          'plus VAT',
    vatIncluded:      vat => `incl. ${vat} % VAT`,
    dependsOnTheCar:  'depends on the car',
    nextChange:       time => `The price changes at ${time}.`,
    allPrices:        'All prices of this tariff',
    appliesNow:       'applies now',
    minPrice:         amount => `At least ${amount}`,
    maxPrice:         amount => `At most ${amount}`,
    moreAboutPrices:  'More about the prices',
    paymentSoon:      'Paying is not possible here yet - for now this page shows the charging point and its price.',
    validUntil:       time => `This page is valid until ${time}.`,
    days:             { MONDAY: 'Mon', TUESDAY: 'Tue', WEDNESDAY: 'Wed', THURSDAY: 'Thu', FRIDAY: 'Fri', SATURDAY: 'Sat', SUNDAY: 'Sun' },
    from:             what => `from ${what}`,
    until:            what => `until ${what}`,
    withReservation:  'with a reservation'
};

export function vocabularyOf(language: Language): Vocabulary {
    return language === 'de' ? de : en;
}

// ---------------------------------------------------------------------------
// Prices
// ---------------------------------------------------------------------------

/**
 * An amount in the tariff's currency, as the phone's language writes it.
 * Up to four decimals where the tariff has them - a price of 0.4899 per kWh
 * is not 0.49 -, but at least the currency's own two.
 */
export function money(amount: number, currency: string, language: Language): string {
    try {
        return new Intl.NumberFormat(language === 'de' ? 'de-DE' : 'en-GB', {
                   style:                  'currency',
                   currency,
                   minimumFractionDigits:  2,
                   maximumFractionDigits:  4
               }).format(amount);
    }
    catch {
        // A currency code Intl does not know: the number and the code.
        return `${amount.toFixed(2)} ${currency}`;
    }
}

/** One price as a line: the amount somebody pays, its unit, and how VAT stands. */
export function priceLine(price: Price, tariff: Tariff, words: Vocabulary, language: Language): { amount: string; unit: string; note: string } {

    const amount  = money(price.gross ?? price.price, tariff.currency, language);
    const unit    = words.perUnit[price.unit] ?? price.unit;

    const notes: string[] = [];

    if (price.gross === null)
        notes.push(words.plusVat);
    else if (tariff.taxIncluded === 'no' && price.vat !== null)
        notes.push(words.vatIncluded(price.vat));

    if (price.conditional)
        notes.push(words.dependsOnTheCar);

    return { amount, unit, note: notes.join(', ') };

}

/** What an element of the tariff depends on, in a few words; '' for nothing. */
export function conditionsOf(restrictions: Restrictions | null, words: Vocabulary): string {

    if (restrictions === null)
        return '';

    const parts: string[] = [];

    if (restrictions.daysOfWeek && restrictions.daysOfWeek.length > 0)
        parts.push(restrictions.daysOfWeek.map(day => words.days[day] ?? day).join(', '));

    if (restrictions.startTime && restrictions.endTime)
        parts.push(`${restrictions.startTime}–${restrictions.endTime}`);
    else if (restrictions.startTime)
        parts.push(words.from(restrictions.startTime));
    else if (restrictions.endTime)
        parts.push(words.until(restrictions.endTime));

    if (restrictions.startDate)          parts.push(words.from (restrictions.startDate));
    if (restrictions.endDate)            parts.push(words.until(restrictions.endDate));
    if (restrictions.minKWh     != null) parts.push(words.from (`${restrictions.minKWh} kWh`));
    if (restrictions.maxKWh     != null) parts.push(words.until(`${restrictions.maxKWh} kWh`));
    if (restrictions.minPowerKW != null) parts.push(words.from (`${restrictions.minPowerKW} kW`));
    if (restrictions.maxPowerKW != null) parts.push(words.until(`${restrictions.maxPowerKW} kW`));
    if (restrictions.minCurrentA != null) parts.push(words.from (`${restrictions.minCurrentA} A`));
    if (restrictions.maxCurrentA != null) parts.push(words.until(`${restrictions.maxCurrentA} A`));
    if (restrictions.minDurationMinutes != null) parts.push(words.from (`${restrictions.minDurationMinutes} min`));
    if (restrictions.maxDurationMinutes != null) parts.push(words.until(`${restrictions.maxDurationMinutes} min`));
    if (restrictions.reservation)        parts.push(words.withReservation);

    return parts.join(' · ');

}

/**
 * A moment as the clock at the charging point shows it - in the location's
 * zone, not the phone's: somebody on holiday reads the time off the station,
 * not off the phone they have not changed.
 */
export function clockTime(iso: string, timeZone: string, language: Language): string {

    const moment = new Date(iso);

    if (Number.isNaN(moment.getTime()))
        return iso;

    const options: Intl.DateTimeFormatOptions = { hour: '2-digit', minute: '2-digit' };

    try {
        return new Intl.DateTimeFormat(language === 'de' ? 'de-DE' : 'en-GB', { ...options, timeZone }).format(moment);
    }
    catch {
        return new Intl.DateTimeFormat(language === 'de' ? 'de-DE' : 'en-GB', options).format(moment);
    }

}

/** The tariff's own words about itself, in the phone's language where it has them. */
export function altTextOf(tariff: Tariff, language: Language): string | null {
    const texts = tariff.altText ?? [];
    return (texts.find(text => text.language.toLowerCase() === language) ?? texts[0])?.text ?? null;
}
