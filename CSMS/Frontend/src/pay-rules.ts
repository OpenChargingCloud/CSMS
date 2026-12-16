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
    | 'busy' | 'used' | 'noPayment' | 'notYours' | 'notNow'
    // Paying in steps with GNU Taler - see CSMS.EVTaler.Page.cs.
    | 'evTalerStep' | 'evTalerExchange' | 'evTalerFailed' | 'evTalerInvalid'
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

/** Where a payment session stands - see WebPaymentSession.cs. */
export type State = 'checked' | 'paying' | 'starting' | 'charging' | 'stopping' | 'ended' | 'failed' | 'evTaler';

/** Why a payment never started a charge. */
export type Failure = 'declined' | 'timeout' | 'refused' | 'offline';

/** One line of a settlement - see WebPaymentSettlement.cs. */
export interface SettlementLine {
    dimension:  'ENERGY' | 'TIME' | 'PARKING_TIME' | 'FLAT' | 'MIN_PRICE' | 'MAX_PRICE' | string;
    element?:   number;
    unit:       'kWh' | 'h' | 'session' | string;
    /** What was billed, step sizes included. */
    quantity:   number;
    /** What was used. */
    used:       number;
    unitPrice:  number;
    vatRate?:   number;
    net:        number;
    vat:        number;
    gross:      number;
}

/**
 * A part of a charge the price changed in without a reading the meter signed
 * at the change: billed at the lowest price that held in it.
 */
export interface BillingError {
    from:       string;
    to:         string;
    dimension:  string;
    unit:       string;
    quantity:   number;
    prices:     number[];
    billed:     number;
}

/** What a charge cost by its tariff, line by line. */
export interface Settlement {
    currency:         string;
    taxIncluded:      'yes' | 'no' | 'na';
    lines:            SettlementLine[];
    net:              number;
    vat:              number;
    gross:            number;
    vatByRate:        { rate: number; net: number; vat: number }[];
    energyKWh:        number;
    chargingSeconds:  number;
    parkingSeconds:   number;
    /** Where the price changed without a signed reading - absent before they were said. */
    billingErrors?:   BillingError[];
}

/** Who sold the charge, as the configuration names them. */
export interface Issuer {
    name:     string;
    address:  string;
    vatId?:   string;
}

/** Where taking the money stands. */
export type CaptureState = 'pending' | 'captured' | 'released' | 'failed';

export interface Receipt {
    number?:          string | null;
    issuer?:          Issuer | null;
    captureState?:    CaptureState | null;
    limitReached?:    boolean;
    /** Null for a charge paid for before the settlement line by line. */
    settlement?:      Settlement | null;
    session:          string;
    started:          string | null;
    ended:            string | null;
    durationMinutes:  number | null;
    energyKWh:        number;
    currency:         string | null;
    cost:             number | null;
    held:             number | null;
    captured:         number | null;
    stoppedReason:    string | null;
    tariffId:         string | null;
    tariffHash:       string | null;
    /** Null where the station sent no signed document. */
    transparency?:    Transparency | null;
}

/** A file of a receipt: GET api/sessions/{id}/receipt/{file}. */
export type ReceiptFile = 'ocmf' | 'chargy';

/**
 * What the CSMS found of the document the meter signed - see
 * CSMS.WebPaymentTransparency.cs: the verdict of ChargyCore, in its words.
 */
export interface Transparency {
    format:        'OCMF' | string;
    verification:  string;
    publicKey:     string | null;
    files:         ReceiptFile[];
}

/**
 * What the receipt says of a signed document: valid; signed, but checked
 * without the key of the meter - OCPP 1.6 sends none -; not valid; or not to
 * be checked here.
 */
export type Verdict = 'valid' | 'noKey' | 'invalid' | 'unchecked';

const invalid: ReadonlySet<string> = new Set([
    'InvalidSignature', 'InvalidPublicKey', 'InvalidMeasurement', 'InplausibleMeasurement',
    'InvalidStartValue', 'InvalidIntermediateValue', 'InvalidStopValue',
    'InconsistentTimestamps', 'InvalidSessionFormat', 'ValidationError'
]);

/** The verdict of ChargyCore as the receipt says it. */
export function verdictOf(verification: string): Verdict {
    if (verification === 'ValidSignature')
        return 'valid';
    if (verification === 'PublicKeyNotFound')
        return 'noKey';
    return invalid.has(verification)
               ? 'invalid'
               : 'unchecked';
}

/** Where a file of a receipt is to be had. */
export function receiptFileURL(apiBase: string, session: string, file: ReceiptFile): string {
    return `${apiBase}/sessions/${encodeURIComponent(session)}/receipt/${file}`;
}

/** The EVSE a good code was scanned at, and what a charge there costs. */
export interface ChargingView {
    ok:          true;
    session:     string;
    state:       State;
    validUntil:  string;
    failure?:    Failure;
    charging?:   { started: string | null; energyKWh: number; costSoFar: number; canStop: boolean; limitReached?: boolean };
    receipt?:    Receipt;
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
    payment:  { available: boolean; provider?: string; hold?: number; currency?: string; timeoutSeconds?: number };
    /** Whether it can be paid in steps with GNU Taler - and, once it is, the session. */
    evTaler?: boolean | EVTalerSession;
}

export interface Refusal {
    ok:                  false;
    reason:              Reason;
    retryAfterSeconds?:  number;
}

export type Answer = ChargingView | Refusal;

const reasons: ReadonlySet<string> = new Set<Reason>([
    'expired', 'invalid', 'occupied', 'outOfOrder', 'offline',
    'reserved', 'noPrice', 'tooMany', 'gone', 'unreachable',
    'busy', 'used', 'noPayment', 'notYours', 'notNow',
    'evTalerStep', 'evTalerExchange', 'evTalerFailed', 'evTalerInvalid'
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
    | { kind: 'session';  id: string; key?: string }
    | { kind: 'fakePSP';  payment: string }
    | { kind: 'nothing' };

/**
 * The address the page was opened at: a scanned code - /p/{payId}/{evseId}
 * ?totp=... - or, once that has been answered, the session it opened -
 * /s/{id}. A scanned address without a code is nothing: there is nothing to
 * ask the CSMS about.
 */
export function routeOf(pathname: string, search: string, hash: string = ''): Route {

    const segments = pathname.split('/').filter(segment => segment.length > 0).map(safeDecode);

    if (segments.length === 3 && segments[0] === 'p') {

        const totp = new URLSearchParams(search).get('totp')?.trim() ?? '';

        if (segments[1]!.length > 0 && segments[2]!.length > 0 && totp.length > 0)
            return { kind: 'check', payId: segments[1]!, evseId: segments[2]!, totp };

    }

    if (segments.length === 2 && segments[0] === 's' && segments[1]!.length > 0) {
        // The link the page offers to keep carries the key that may stop the
        // charge in its fragment, which no server and no log ever sees.
        const key = new URLSearchParams(hash.replace(/^#/, '')).get('key')?.trim();
        return key ? { kind: 'session', id: segments[1]!, key } : { kind: 'session', id: segments[1]! };
    }

    if (segments.length === 2 && segments[0] === 'fakepsp' && segments[1]!.length > 0)
        return { kind: 'fakePSP', payment: segments[1]! };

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

    // The key goes too: it is kept by the page, not in the address bar.
    if (answer.ok)
        return `/s/${encodeURIComponent(answer.session)}`;

    if (route.kind === 'check')
        return `/p/${encodeURIComponent(route.payId)}/${encodeURIComponent(route.evseId)}`;

    return null;

}

// ---------------------------------------------------------------------------
// Paying in steps with GNU Taler (EV Taler) - see CSMS.EVTaler.Page.cs
// ---------------------------------------------------------------------------

/** A step: what one payment buys, e.g. { quantity: '5', unit: 'kWh' }. */
export interface EVTalerStep {
    quantity:  string;
    unit:      'kWh' | 'min' | string;
}

/** An exchange of GNU Taler the merchant takes coins of. */
export interface EVTalerExchange {
    masterPublicKey:  string;
    baseURL:          string;
    currency:         string;
    name?:            string;
}

/** What a session at the EVSE can be asked for, as the roaming network proves it. */
export interface EVTalerOptions {
    currency:   string;
    rates:      { perKWh?: string; perHour?: string; flat?: string };
    steps:      EVTalerStep[];
    exchanges:  EVTalerExchange[];
}

/** A session, as the page session says it. */
export interface EVTalerSession {
    sessionId:  string;
    exchange:   string;
    step:       EVTalerStep;
    cap?:       string;
    events:     string;
    lastEvent:  number;
    stopped:    boolean;
    settled:    boolean;
}

/** One event of a session, numbered from 1, as the offers server of WWCP_POI says them. */
export interface EVTalerEvent {
    seq:           number;
    type:          'offer' | 'refused' | 'paid' | 'unpaid' | 'meterValue' | 'stopped' | 'settlement' | string;
    step?:         number;
    orderId?:      string;
    talerPayURI?:  string;
    amount?:       string;
    covers?:       { from?: string; to?: string; unit?: string };
    payDeadline?:  string;
    at?:           string;
    reason?:       string;
    statement?:    { price?: string; paid?: string; refunded?: string; currency?: string; energy?: string };
    refunds?:      { orderId: string; amount: string; talerRefundURI?: string }[];
}

/** Where a session stands, read from its events. */
export interface EVTalerStatus {
    /** Waiting for a step to be paid, charging, stopped, or settled. */
    phase:       'toPay' | 'charging' | 'stopped' | 'settled';
    /** The offer to pay now: the last one, neither paid nor given up. */
    toPay:       EVTalerEvent | null;
    paidSteps:   number;
    /** What the paid steps cost together. */
    paid:        { currency: string; value: number } | null;
    /** Whether the station said it began, with the reading its meter signed. */
    started:     boolean;
    stopReason:  string | null;
    /** Whether an offer failed the checks of the CSMS. */
    refused:     boolean;
    settlement:  EVTalerEvent | null;
}

/** An amount as GNU Taler writes it, "EUR:0.60". */
export function talerAmountOf(text: string | undefined): { currency: string; value: number } | null {
    const match = /^([A-Z]{3,11}):([0-9]+(?:\.[0-9]+)?)$/.exec(text ?? '');
    return match ? { currency: match[1]!, value: Number(match[2]) } : null;
}

/** Only links of GNU Taler's own scheme are offered, nothing else an answer might name. */
export function isTalerURI(uri: string | undefined): boolean {
    return /^taler:\/\/(pay|refund)\//i.test(uri ?? '');
}

/** Where a session stands, as its events say it. */
export function evTalerStatusOf(events: readonly EVTalerEvent[]): EVTalerStatus {

    const paidSteps   = new Set<number>();
    const givenUp     = new Set<number>();
    let   lastOffer   = null as EVTalerEvent | null;
    let   started     = false;
    let   stopReason  = null as string | null;
    let   refused     = false;
    let   settlement  = null as EVTalerEvent | null;
    let   paid        = null as { currency: string; value: number } | null;

    const offers = new Map<number, EVTalerEvent>();

    for (const event of events) {
        switch (event.type) {
            case 'offer':
                lastOffer = event;
                if (event.step !== undefined) offers.set(event.step, event);
                break;
            case 'paid':
                if (event.step !== undefined) paidSteps.add(event.step);
                break;
            case 'unpaid':
                if (event.step !== undefined) givenUp.add(event.step);
                break;
            case 'refused':
                refused = true;
                break;
            case 'meterValue':
                if (event.at === 'start') started = true;
                break;
            case 'stopped':
                stopReason = event.reason ?? '';
                break;
            case 'settlement':
                settlement = event;
                break;
        }
    }

    for (const step of paidSteps) {
        const amount = talerAmountOf(offers.get(step)?.amount);
        if (amount)
            paid = { currency: amount.currency, value: Math.round(((paid?.value ?? 0) + amount.value) * 100) / 100 };
    }

    const toPay = stopReason === null && lastOffer?.step !== undefined &&
                  !paidSteps.has(lastOffer.step) && !givenUp.has(lastOffer.step)
                      ? lastOffer
                      : null;

    return {
        phase:      settlement !== null ? 'settled'
                  : stopReason !== null ? 'stopped'
                  : toPay !== null && paidSteps.size === 0 ? 'toPay'
                  : 'charging',
        toPay,
        paidSteps:  paidSteps.size,
        paid,
        started,
        stopReason,
        refused,
        settlement
    };

}

/** The options of a session, where the answer gives them. */
export function evTalerOptionsOf(json: unknown): EVTalerOptions | null {

    if (typeof json !== 'object' || json === null)
        return null;

    const answer = json as Record<string, unknown>;

    return answer['ok'] === true &&
           typeof answer['currency'] === 'string' &&
           Array.isArray(answer['steps']) &&
           Array.isArray(answer['exchanges'])
               ? json as EVTalerOptions
               : null;

}

/** The events of an answer, and whether there will be no more. */
export function evTalerEventsOf(json: unknown): { events: EVTalerEvent[]; ended: boolean } | null {

    if (typeof json !== 'object' || json === null)
        return null;

    const answer = json as Record<string, unknown>;

    return answer['ok'] === true && Array.isArray(answer['events'])
               ? { events: (answer['events'] as EVTalerEvent[]).filter(event => typeof event?.seq === 'number' && typeof event?.type === 'string'),
                   ended:  answer['ended'] === true }
               : null;

}

/** A step in words: "5 kWh", "15 Minuten". */
export function stepWords(step: EVTalerStep, words: Vocabulary, language: Language): string {
    const quantity = Number(step.quantity).toLocaleString(language === 'de' ? 'de-DE' : 'en-GB', { maximumFractionDigits: 3 });
    return step.unit === 'min'
               ? words.evTaler.minutes(quantity)
               : `${quantity} ${step.unit}`;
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
    payAndCharge:     (hold: string) => string;
    holdNote:         (hold: string, minutes: number) => string;
    paying:           string;
    starting:         string;
    charging:         string;
    stopping:         string;
    ended:            string;
    failures:         Record<Failure, string>;
    energy:           string;
    costSoFar:        string;
    since:            (time: string) => string;
    stop:             string;
    keepThisLink:     string;
    noStopHere:       string;
    receipt:          string;
    duration:         (minutes: number) => string;
    durationLabel:    string;
    cost:             string;
    held:             string;
    charged:          string;
    released:         string;
    receiptNumber:    string;
    date:             string;
    vatId:            string;
    lines:            Record<string, string>;
    net:              string;
    vatAt:            (rate: string) => string;
    total:            string;
    captureStates:    Record<CaptureState, string>;
    limitReached:     string;
    notAnInvoice:     string;
    /** Said under the lines where the price changed without a signed reading at the change. */
    billingError:     string;
    transparency:     string;
    verdicts:         Record<Verdict, (status: string) => string>;
    notSigned:        string;
    meterKey:         string;
    files:            Record<ReceiptFile, string>;
    checkYourself:    string;
    fakePSP:          string;
    fakeAmount:       (amount: string) => string;
    fakeAccept:       string;
    fakeDecline:      string;
    fakeNoAnswer:     string;
    evTaler:          EVTalerWords;
}

/** What the page says of paying in steps with GNU Taler. */
export interface EVTalerWords {
    payInSteps:      string;
    how:             string;
    step:            string;
    exchange:        string;
    cap:             string;
    capNote:         string;
    ask:             string;
    rates:           (perKWh: string | null, perHour: string | null, flat: string | null) => string;
    minutes:         (quantity: string) => string;
    offer:           (step: number, amount: string) => string;
    covers:          (from: string, to: string, unit: string) => string;
    payInWallet:     string;
    payBy:           (time: string) => string;
    waiting:         string;
    charging:        (steps: number) => string;
    paidSoFar:       (amount: string) => string;
    nextStep:        string;
    stopped:         Record<string, string>;
    refused:         string;
    settlement:      string;
    price:           string;
    paid:            string;
    refunded:        string;
    collectRefund:   string;
    noStatement:     string;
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
        unreachable:  { headline: 'Keine Verbindung',                 text: 'Der Server antwortet gerade nicht. Bitte versuche es gleich noch einmal.' },
        busy:         { headline: 'Gerade wird hier bezahlt',         text: 'Jemand anderes bezahlt gerade für diesen Ladepunkt.' },
        used:         { headline: 'Mit diesem Code wurde schon bezahlt', text: 'Bitte scanne den QR-Code am Ladepunkt noch einmal.' },
        noPayment:    { headline: 'Bezahlen ist hier nicht möglich',  text: 'An diesem Ladepunkt kann über diese Seite nicht bezahlt werden.' },
        notYours:     { headline: 'Das darf nur, wer bezahlt hat',    text: 'Beenden kann die Ladung nur das Gerät, mit dem bezahlt wurde, oder wer den Link dazu hat.' },
        notNow:       { headline: 'Das geht gerade nicht',            text: 'Bitte versuche es gleich noch einmal.' },
        evTalerStep:      { headline: 'Diese Schrittgröße gibt es hier nicht', text: 'Bitte wähle eine der angebotenen Schrittgrößen.' },
        evTalerExchange:  { headline: 'Diese Taler nimmt der Betreiber nicht',  text: 'Bitte wähle einen der angebotenen Exchanges.' },
        evTalerFailed:    { headline: 'Mit GNU Taler geht es gerade nicht',     text: 'Es kam kein Angebot zustande, das die Prüfung bestanden hat. Bitte scanne den QR-Code noch einmal oder bezahle anders.' },
        evTalerInvalid:   { headline: 'Das geht so nicht',                      text: 'Bitte wähle eine Schrittgröße und einen Exchange.' }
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
    perUnit:          { kWh: 'pro kWh', min: 'pro Minute', session: 'pro Ladevorgang' },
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
    withReservation:  'bei Reservierung',
    payAndCharge:     hold => `Bezahlen und laden (${hold} vormerken)`,
    holdNote:         (hold, minutes) => `Vorgemerkt werden ${hold}; abgebucht wird nur, was die Ladung kostet. Die Ladestation hält den Ladepunkt ${minutes} Minuten für dich frei.`,
    paying:           'Die Zahlung läuft …',
    starting:         'Bezahlt. Die Ladestation startet …',
    charging:         'Es wird geladen.',
    stopping:         'Die Ladung wird beendet …',
    ended:            'Die Ladung ist beendet.',
    failures: {
        declined:     'Die Zahlung wurde abgelehnt. Es wurde nichts abgebucht.',
        timeout:      'Die Zahlung kam nicht rechtzeitig zustande. Es wurde nichts abgebucht.',
        refused:      'Die Ladestation hat die Ladung nicht gestartet. Die Vormerkung wurde aufgehoben.',
        offline:      'Die Ladestation war nicht erreichbar. Es wurde nichts abgebucht.'
    },
    energy:           'Energie',
    costSoFar:        'Kosten bisher',
    since:            time => `seit ${time}`,
    stop:             'Laden beenden',
    keepThisLink:     'Mit diesem Link kannst du die Ladung auch von einem anderen Gerät aus beenden - bitte aufheben:',
    noStopHere:       'Beenden kann die Ladung nur, wer bezahlt hat. Hier lässt sie sich nur ansehen.',
    receipt:          'Beleg',
    duration:         minutes => `${minutes} min`,
    durationLabel:    'Dauer',
    cost:             'Kosten',
    held:             'Vorgemerkt',
    charged:          'Abgebucht',
    released:         'Freigegeben',
    receiptNumber:    'Belegnummer',
    date:             'Datum',
    vatId:            'USt-IdNr.',
    lines:            { ENERGY: 'Energie', TIME: 'Ladezeit', PARKING_TIME: 'Standzeit', FLAT: 'Grundpreis', MIN_PRICE: 'Mindestpreis', MAX_PRICE: 'Höchstpreis' },
    net:              'Netto',
    vatAt:            rate => `USt. ${rate} %`,
    total:            'Gesamt',
    captureStates: {
        pending:      'Die Abbuchung steht noch aus.',
        captured:     'Abgebucht; der Rest der Vormerkung ist freigegeben.',
        released:     'Es wurde nichts abgebucht; die Vormerkung ist freigegeben.',
        failed:       'Die Abbuchung ist fehlgeschlagen. Der Betreiber meldet sich, falls nötig.'
    },
    limitReached:     'Die Ladung wurde beendet, weil sie den vorgemerkten Betrag erreicht hat.',
    notAnInvoice:     'Dieser Beleg ist keine Rechnung.',
    billingError:     'Als sich der Preis während der Ladung änderte, hat der Zähler keinen Wert signiert. Was dazwischen geladen wurde, ist zum niedrigeren Preis berechnet.',
    transparency:     'Messwerte prüfen',
    verdicts: {
        valid:        () => 'Der Zähler hat die Messwerte signiert; die Signatur ist gültig.',
        noKey:        () => 'Der Zähler hat die Messwerte signiert. Seinen öffentlichen Schlüssel hat die Ladesäule nicht mitgeschickt: Er steht auf dem Zähler, damit lässt sich die Signatur prüfen.',
        invalid:      status => `Die Signatur der Messwerte ist nicht gültig (${status}).`,
        unchecked:    status => `Der Zähler hat die Messwerte signiert; hier ließ sich die Signatur nicht prüfen (${status}).`
    },
    notSigned:        'Für diese Ladung hat die Ladesäule keine signierten Messwerte geschickt.',
    meterKey:         'Öffentlicher Schlüssel des Zählers',
    files:            { ocmf: 'Signierte Messwerte (OCMF)', chargy: 'Transparenzdatensatz (Chargy)' },
    checkYourself:    'Beide Dateien lassen sich mit einer Transparenzsoftware wie Chargy selbst prüfen.',
    fakePSP:          'Test-Zahlung',
    fakeAmount:       amount => `Es sollen ${amount} vorgemerkt werden. Hier wird kein Geld bewegt: Wie soll die Zahlung ausgehen?`,
    fakeAccept:       'Zahlung annehmen',
    fakeDecline:      'Zahlung ablehnen',
    fakeNoAnswer:     'Nicht antworten',
    evTaler: {
        payInSteps:     'In Schritten mit GNU Taler bezahlen',
        how:            'Du bezahlst jeden Schritt vorab mit deiner Taler-Wallet und lädst bis dahin; kurz vor dem Ende kommt das Angebot für den nächsten. Was du bezahlt und nicht geladen hast, bekommst du zurück.',
        step:           'Schrittgröße',
        exchange:       'Exchange deiner Taler',
        cap:            'Höchstens (freiwillig)',
        capNote:        'Mehr als diesen Betrag bietet die Seite nicht an.',
        ask:            'Ersten Schritt anfordern',
        rates:          (perKWh, perHour, flat) => [ perKWh ? `${perKWh} pro kWh` : null, perHour ? `${perHour} pro Stunde` : null, flat ? `${flat} je Ladevorgang` : null ].filter(Boolean).join(', '),
        minutes:        quantity => `${quantity} Minuten`,
        offer:          (step, amount) => `Schritt ${step}: ${amount}`,
        covers:         (from, to, unit) => unit === 'min' ? `für die Minuten ${from} bis ${to}` : `für ${from} bis ${to} ${unit}`,
        payInWallet:    'Mit der Taler-Wallet bezahlen',
        payBy:          time => `Bitte bis ${time} bezahlen.`,
        waiting:        'Warte auf die Zahlung …',
        charging:       steps => steps === 1 ? 'Es wird geladen; ein Schritt ist bezahlt.' : `Es wird geladen; ${steps} Schritte sind bezahlt.`,
        paidSoFar:      amount => `Bezahlt bisher: ${amount}`,
        nextStep:       'Der nächste Schritt ist da:',
        stopped: {
            driver:     'Die Ladung wurde beendet.',
            vehicle:    'Das Fahrzeug hat die Ladung beendet.',
            cap:        'Die Ladung hat deinen Höchstbetrag erreicht.',
            unpaid:     'Ein Schritt wurde nicht rechtzeitig bezahlt; die Ladung ist beendet.',
            limit:      'Was bezahlt war, ist geladen; die Ladung ist beendet.',
            operator:   'Der Betreiber hat die Ladung beendet.',
            refused:    'Die Ladestation hat die Ladung nicht gestartet.'
        },
        refused:        'Ein Angebot hat die Prüfung dieser Seite nicht bestanden; die Sitzung wurde beendet.',
        settlement:     'Abrechnung',
        price:          'Preis',
        paid:           'Bezahlt',
        refunded:       'Erstattet',
        collectRefund:  'Erstattung in der Wallet abholen',
        noStatement:    'Ohne signierten Zählerstand ist nichts abzurechnen: alles Bezahlte wird erstattet.'
    }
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
        unreachable:  { headline: 'No connection',                      text: 'The server does not answer right now. Please try again in a moment.' },
        busy:         { headline: 'Somebody is paying here',            text: 'Somebody else is paying for this charging point right now.' },
        used:         { headline: 'This code was already paid with',    text: 'Please scan the QR code at the charging point again.' },
        noPayment:    { headline: 'Paying is not possible here',        text: 'This charging point cannot be paid for on this page.' },
        notYours:     { headline: 'Only whoever paid may do that',      text: 'Only the device that paid, or whoever has its link, can stop the charge.' },
        notNow:       { headline: 'Not possible right now',             text: 'Please try again in a moment.' },
        evTalerStep:      { headline: 'That step size is not offered here', text: 'Please choose one of the step sizes offered.' },
        evTalerExchange:  { headline: 'The operator does not take these Taler', text: 'Please choose one of the exchanges offered.' },
        evTalerFailed:    { headline: 'GNU Taler does not work right now',   text: 'No offer came about that passed the checks. Please scan the QR code again or pay another way.' },
        evTalerInvalid:   { headline: 'That does not work',                  text: 'Please choose a step size and an exchange.' }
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
    perUnit:          { kWh: 'per kWh', min: 'per minute', session: 'per charge' },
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
    withReservation:  'with a reservation',
    payAndCharge:     hold => `Pay and charge (hold ${hold})`,
    holdNote:         (hold, minutes) => `${hold} is held; only what the charge costs is taken. The charging station keeps the charging point free for you for ${minutes} minutes.`,
    paying:           'Payment in progress …',
    starting:         'Paid. The charging station is starting …',
    charging:         'Charging.',
    stopping:         'The charge is being stopped …',
    ended:            'The charge has ended.',
    failures: {
        declined:     'The payment was declined. Nothing was taken.',
        timeout:      'The payment did not go through in time. Nothing was taken.',
        refused:      'The charging station did not start the charge. The hold was released.',
        offline:      'The charging station could not be reached. Nothing was taken.'
    },
    energy:           'Energy',
    costSoFar:        'Cost so far',
    since:            time => `since ${time}`,
    stop:             'Stop charging',
    keepThisLink:     'With this link you can stop the charge from another device as well - please keep it:',
    noStopHere:       'Only whoever paid can stop the charge. Here it can only be watched.',
    receipt:          'Receipt',
    duration:         minutes => `${minutes} min`,
    durationLabel:    'Duration',
    cost:             'Cost',
    held:             'Held',
    charged:          'Charged',
    released:         'Released',
    receiptNumber:    'Receipt number',
    date:             'Date',
    vatId:            'VAT ID',
    lines:            { ENERGY: 'Energy', TIME: 'Charging time', PARKING_TIME: 'Parking time', FLAT: 'Flat fee', MIN_PRICE: 'Minimum price', MAX_PRICE: 'Maximum price' },
    net:              'Net',
    vatAt:            rate => `VAT ${rate} %`,
    total:            'Total',
    captureStates: {
        pending:      'The amount has not been taken yet.',
        captured:     'Taken; the rest of the hold was released.',
        released:     'Nothing was taken; the hold was released.',
        failed:       'Taking the amount failed. The operator will be in touch if need be.'
    },
    limitReached:     'The charge was stopped because it reached the amount held.',
    notAnInvoice:     'This receipt is not an invoice.',
    billingError:     'When the price changed during the charge, the meter signed no reading. What was charged in between is billed at the lower price.',
    transparency:     'Check the readings',
    verdicts: {
        valid:        () => 'The meter signed the readings; the signature is valid.',
        noKey:        () => 'The meter signed the readings. The charging station did not send its public key: it is printed on the meter, and the signature can be checked with it.',
        invalid:      status => `The signature of the readings is not valid (${status}).`,
        unchecked:    status => `The meter signed the readings; the signature could not be checked here (${status}).`
    },
    notSigned:        'The charging station sent no signed readings for this charge.',
    meterKey:         'Public key of the meter',
    files:            { ocmf: 'Signed readings (OCMF)', chargy: 'Transparency record (Chargy)' },
    checkYourself:    'Both files can be checked with transparency software such as Chargy.',
    fakePSP:          'Test payment',
    fakeAmount:       amount => `${amount} is to be held. No money moves here: how should the payment go?`,
    fakeAccept:       'Accept the payment',
    fakeDecline:      'Decline the payment',
    fakeNoAnswer:     'Do not answer',
    evTaler: {
        payInSteps:     'Pay in steps with GNU Taler',
        how:            'You pay each step in advance with your Taler wallet and charge up to it; shortly before its end the offer for the next one comes. What you paid and did not charge is refunded.',
        step:           'Step size',
        exchange:       'Exchange of your Taler',
        cap:            'At most (optional)',
        capNote:        'The page offers nothing beyond this amount.',
        ask:            'Ask for the first step',
        rates:          (perKWh, perHour, flat) => [ perKWh ? `${perKWh} per kWh` : null, perHour ? `${perHour} per hour` : null, flat ? `${flat} per session` : null ].filter(Boolean).join(', '),
        minutes:        quantity => `${quantity} minutes`,
        offer:          (step, amount) => `Step ${step}: ${amount}`,
        covers:         (from, to, unit) => unit === 'min' ? `for minutes ${from} to ${to}` : `for ${from} to ${to} ${unit}`,
        payInWallet:    'Pay with the Taler wallet',
        payBy:          time => `Please pay by ${time}.`,
        waiting:        'Waiting for the payment …',
        charging:       steps => steps === 1 ? 'Charging; one step is paid.' : `Charging; ${steps} steps are paid.`,
        paidSoFar:      amount => `Paid so far: ${amount}`,
        nextStep:       'The next step is here:',
        stopped: {
            driver:     'The charge was stopped.',
            vehicle:    'The vehicle stopped the charge.',
            cap:        'The charge reached your maximum amount.',
            unpaid:     'A step was not paid in time; the charge has ended.',
            limit:      'What was paid has been charged; the charge has ended.',
            operator:   'The operator stopped the charge.',
            refused:    'The charging station did not start the charge.'
        },
        refused:        'An offer did not pass the checks of this page; the session was ended.',
        settlement:     'Settlement',
        price:          'Price',
        paid:           'Paid',
        refunded:       'Refunded',
        collectRefund:  'Collect the refund in the wallet',
        noStatement:    'Without a signed meter reading there is nothing to bill: everything paid is refunded.'
    }
};

/** The link that brings back the stop button, from another phone if need be. */
export function returnLink(origin: string, session: string, key: string): string {
    return `${origin}/s/${encodeURIComponent(session)}#key=${encodeURIComponent(key)}`;
}

/** Whether the page keeps asking, and how often: quickly while things happen. */
export function refreshAfter_ms(state: State): number | null {
    switch (state) {
        case 'paying':
        case 'starting':
        case 'stopping':  return 2_000;
        case 'charging':  return 5_000;
        case 'checked':   return 15_000;
        default:          return null;
    }
}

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

/**
 * One price as a line: the amount somebody pays, its unit, and how VAT stands.
 * Time is priced per minute, as AFIR Art. 5(4) has it shown, though OCPI
 * names it per hour.
 */
export function priceLine(price: Price, tariff: Tariff, words: Vocabulary, language: Language): { amount: string; unit: string; note: string } {

    const perHour = price.unit === 'h';
    const amount  = money(perMinute(price.gross ?? price.price, perHour), tariff.currency, language);
    const unit    = words.perUnit[perHour ? 'min' : price.unit] ?? price.unit;

    const notes: string[] = [];

    if (price.gross === null)
        notes.push(words.plusVat);
    else if (tariff.taxIncluded === 'no' && price.vat !== null)
        notes.push(words.vatIncluded(price.vat));

    if (price.conditional)
        notes.push(words.dependsOnTheCar);

    return { amount, unit, note: notes.join(', ') };

}

/**
 * One line of a receipt: what it was, how much of it, and what it cost - the
 * gross, which is what was paid. Time is counted in minutes, as a phone's
 * owner counts it; a fee once a charge has no quantity worth saying.
 */
export function receiptLine(line: SettlementLine, currency: string, words: Vocabulary, language: Language): { label: string; quantity: string; amount: string } {

    const locale  = language === 'de' ? 'de-DE' : 'en-GB';
    const label   = words.lines[line.dimension] ?? line.dimension;

    let quantity = '';

    if (line.unit === 'kWh')
        quantity = `${line.quantity.toLocaleString(locale, { maximumFractionDigits: 3 })} kWh × ${money(line.unitPrice, currency, language)}`;

    else if (line.unit === 'h')
        quantity = `${(line.quantity * 60).toLocaleString(locale, { maximumFractionDigits: 1 })} min × ${money(perMinute(line.unitPrice, true), currency, language)}/min`;

    return { label, quantity, amount: money(line.gross, currency, language) };

}

/**
 * A price per hour as one per minute, to four decimals at most - which is
 * what money() writes; anything else as it is.
 */
export function perMinute(price: number, perHour: boolean): number {
    return perHour ? Math.round(price / 60 * 10_000) / 10_000 : price;
}

/** A VAT rate as a receipt writes it: 19, 7, 5.5. */
export function rateOf(rate: number, language: Language): string {
    return rate.toLocaleString(language === 'de' ? 'de-DE' : 'en-GB', { maximumFractionDigits: 2 });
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
