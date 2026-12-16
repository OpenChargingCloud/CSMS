// What the page decides, as opposed to what it draws - see pay-rules.test.ts.
import { addressAfter,
         altTextOf,
         answerOf,
         clockTime,
         conditionsOf,
         evTalerEventsOf,
         evTalerOptionsOf,
         evTalerStatusOf,
         isTalerURI,
         languageOf,
         stepWords,
         talerAmountOf,
         priceLine,
         rateOf,
         receiptFileURL,
         receiptLine,
         refreshAfter_ms,
         returnLink,
         routeOf,
         money,
         verdictOf,
         vocabularyOf,
         type Answer,
         type ChargingView,
         type EVTalerEvent,
         type EVTalerOptions,
         type EVTalerSession,
         type Language,
         type Price,
         type Refusal,
         type Route,
         type Settlement,
         type Vocabulary } from './pay-rules';

import { config } from '@node/config';
import { must } from '@node/html';
import { html, nothing, render, type TemplateResult } from '@node/view';

import './styles/pay.scss';

/**
 * The web payment page: what a phone opens from the QR code at a charging
 * point.
 *
 * Its own entry point and its own page, served by its own server on its own
 * port - see WebPaymentHTTPAPI.cs. None of the web interface is in it: no
 * sign-in, no router, nothing that talks to /api/v1.
 *
 * It asks the CSMS whether the code is good and what a charge here costs;
 * pays (the phone is sent to the payment provider's page and back); and then
 * keeps asking how the charge goes, until it ended and there is a receipt.
 *
 * The code leaves the address bar as soon as it has been answered: a page
 * bookmarked, shared or put back on the screen tomorrow carries the session,
 * which runs out, and not the code. The key that may stop a charge is kept by
 * the page (and as a cookie only the payment server reads), and offered as a
 * link whose fragment no server ever sees.
 */

const language: Language  = languageOf(globalThis.navigator?.languages ?? [ globalThis.navigator?.language ?? 'en' ]);
const words: Vocabulary   = vocabularyOf(language);
const root                = must<HTMLElement>(document, '#pay');

let timer: number | undefined;
let busy  = false;

/** The view last drawn: drawn again when something of EV Taler comes in. */
let lastView: ChargingView | null = null;

/**
 * EV Taler on this page: the options of the session, what was chosen of them
 * (kept over the refreshes of the page), and the events of the session once
 * it was asked for, followed by one long poll at a time.
 */
const evTaler = {
    optionsFor:  null as string | null,
    options:     null as EVTalerOptions | null,
    step:        0,
    exchange:    0,
    cap:         '',
    following:   null as string | null,
    events:      [] as EVTalerEvent[],
    ended:       false
};

document.documentElement.lang  = language;
document.title                 = words.title;

void start();

async function start(): Promise<void> {

    const route = routeOf(location.pathname, location.search, location.hash);

    if (route.kind === 'nothing') {
        draw(nothingToAsk());
        return;
    }

    if (route.kind === 'fakePSP') {
        await fakePSP(route.payment);
        return;
    }

    if (route.kind === 'session' && route.key) {
        keep(route.id, route.key);
        history.replaceState(null, '', `/s/${encodeURIComponent(route.id)}`);
    }

    draw(asking());

    await ask(route);

}

// ---------------------------------------------------------------------------
// Asking
// ---------------------------------------------------------------------------

type Question = Exclude<Route, { kind: 'nothing' } | { kind: 'fakePSP' }>;

/** One question to the CSMS, and the page drawn from its answer. */
async function ask(route: Question): Promise<void> {

    const answer = await question(route);

    const address = addressAfter(route, answer);
    if (address !== null && address !== location.pathname + location.search)
        history.replaceState(null, '', address);

    show(answer, route);

}

function show(answer: Answer, route: Question): void {

    if (answer.ok) {

        lastView = answer;

        draw(chargingView(answer));

        // EV Taler: what can be asked for, once; and once asked, its events.
        if (answer.state === 'checked' && answer.evTaler === true && evTaler.optionsFor !== answer.session)
            void evTalerOptions(answer);

        if (answer.state === 'evTaler')
            evTalerFollow(answer.session);

        const after = refreshAfter_ms(answer.state);
        if (after !== null)
            later(() => ask({ kind: 'session', id: answer.session }), after);

    }
    else {
        draw(refusal(answer));
        // Waiting out a limit is something the page can do by itself; every
        // other refusal needs somebody to scan again.
        if (answer.reason === 'tooMany' && route.kind === 'session')
            later(() => ask(route), (answer.retryAfterSeconds ?? 60) * 1000);
    }

}

async function question(route: Question): Promise<Answer> {

    return route.kind === 'check'
               ? await call('POST', '/check', { payId: route.payId, evseId: route.evseId, totp: route.totp })
               : await call('GET',  `/sessions/${encodeURIComponent(route.id)}`);

}

/** A question of the payment API, its answer as the page reads it. */
async function call(method: 'GET' | 'POST', path: string, body?: object): Promise<Answer> {
    return answerOf(await callJSON(method, path, body));
}

async function callJSON(method: 'GET' | 'POST', path: string, body?: object): Promise<unknown> {

    try {

        const response = await fetch(`${config.apiBase}${path}`, {
            method,
            cache:           'no-store',
            // The cookie of the payment server, which says who paid: sent to
            // this server and no other.
            credentials:     'same-origin',
            referrerPolicy:  'no-referrer',
            headers:         body === undefined
                                 ? { 'Accept': 'application/json' }
                                 : { 'Accept': 'application/json', 'Content-Type': 'application/json' },
            ...(body === undefined ? {} : { body: JSON.stringify(body) })
        });

        if (!response.ok && response.status !== 429)
            return null;

        return await response.json();

    }
    catch {
        return null;
    }

}

function later(what: () => Promise<void>, after_ms: number): void {
    if (timer !== undefined)
        clearTimeout(timer);
    timer = window.setTimeout(() => { timer = undefined; void what(); }, after_ms);
}

function draw(template: TemplateResult): void {
    render(root, template);
}

// ---------------------------------------------------------------------------
// The key that may stop a charge
// ---------------------------------------------------------------------------

function keyOf(session: string): string | null {
    try {
        return globalThis.localStorage?.getItem(`wp:${session}`) ?? null;
    }
    catch {
        return null;
    }
}

function keep(session: string, key: string): void {
    try {
        globalThis.localStorage?.setItem(`wp:${session}`, key);
    }
    catch {
        // A browser that keeps nothing still has the cookie, and the link.
    }
}

// ---------------------------------------------------------------------------
// Doing
// ---------------------------------------------------------------------------

async function pay(view: ChargingView): Promise<void> {

    if (busy) return;
    busy = true;

    try {

        const answer = await callJSON('POST', `/sessions/${encodeURIComponent(view.session)}/pay`) as { ok?: boolean; key?: string; redirect?: string } | null;
        const read   = answerOf(answer);

        if (read.ok && answer?.key && answer.redirect) {
            keep(view.session, answer.key);
            // The provider's page; it sends the phone back to the session.
            location.assign(answer.redirect);
            return;
        }

        show(read, { kind: 'session', id: view.session });

    }
    finally {
        busy = false;
    }

}

async function stop(view: ChargingView): Promise<void> {

    if (busy) return;
    busy = true;

    try {
        const key = keyOf(view.session);
        show(await call('POST', `/sessions/${encodeURIComponent(view.session)}/stop`, key ? { key } : {}),
             { kind: 'session', id: view.session });
    }
    finally {
        busy = false;
    }

}

// ---------------------------------------------------------------------------
// Paying in steps with GNU Taler (EV Taler)
// ---------------------------------------------------------------------------

/** What a session at the EVSE can be asked for, as the roaming network proves it. */
async function evTalerOptions(view: ChargingView): Promise<void> {

    evTaler.optionsFor  = view.session;
    evTaler.options     = evTalerOptionsOf(await callJSON('GET', `/sessions/${encodeURIComponent(view.session)}/evtaler`));

    // Without options there is no EV Taler here - the card says nothing then.
    if (lastView?.session === view.session && lastView.state === 'checked')
        draw(chargingView(lastView));

}

async function startEVTaler(view: ChargingView): Promise<void> {

    const options   = evTaler.options;
    const step      = options?.steps[evTaler.step];
    const exchange  = options?.exchanges[evTaler.exchange];

    if (busy || !options || !step || !exchange) return;
    busy = true;

    try {

        const cap     = evTaler.cap.trim().replace(',', '.');
        const answer  = await callJSON('POST', `/sessions/${encodeURIComponent(view.session)}/evtaler`, {
                            exchange:  exchange.masterPublicKey,
                            step:      { quantity: step.quantity, unit: step.unit },
                            // In the currency of the tariff, a plain decimal - as EVTalerSessionRequest reads it.
                            ...(/^[0-9]+(\.[0-9]{1,2})?$/.test(cap) ? { cap } : {})
                        }) as { key?: string; events?: unknown } | null;

        const read    = answerOf(answer);

        if (read.ok && answer?.key)
            keep(view.session, answer.key);

        if (read.ok)
            evTalerTake(view.session, evTalerEventsOf({ ok: true, events: answer?.events ?? [] }));

        show(read, { kind: 'session', id: view.session });

    }
    finally {
        busy = false;
    }

}

/** New events of the session, in their order, once each. */
function evTalerTake(session: string, read: { events: EVTalerEvent[]; ended: boolean } | null): void {

    if (evTaler.following !== session) {
        evTaler.following  = session;
        evTaler.events     = [];
        evTaler.ended      = false;
    }

    for (const event of read?.events ?? [])
        if (event.seq === evTaler.events.length + 1)
            evTaler.events.push(event);

    if (read?.ended)
        evTaler.ended = true;

}

let evTalerPolling: string | null = null;

/** Follows the events of a session with one long poll at a time, until there are no more. */
function evTalerFollow(session: string): void {

    if (evTalerPolling === session)
        return;

    evTalerPolling = session;

    if (evTaler.following !== session)
        evTalerTake(session, null);

    void (async () => {

        let failures = 0;

        while (evTalerPolling === session && !evTaler.ended) {

            const read = evTalerEventsOf(await callJSON('GET',
                             `/sessions/${encodeURIComponent(session)}/evtaler/events?after=${evTaler.events.length}&timeoutMs=25000`));

            if (read === null) {
                // A server that does not answer, or a session that is gone:
                // asked again a little later, and the page with it.
                if (++failures >= 3) {
                    evTalerPolling = null;
                    await ask({ kind: 'session', id: session });
                    return;
                }
                await new Promise(resolve => setTimeout(resolve, 2_000 * failures));
                continue;
            }

            failures = 0;

            const before = evTaler.events.length;
            evTalerTake(session, read);

            if (evTaler.events.length !== before || evTaler.ended)
                if (lastView?.session === session && lastView.state === 'evTaler')
                    draw(chargingView(lastView));

        }

        if (evTalerPolling === session)
            evTalerPolling = null;

    })();

}

async function stopEVTaler(view: ChargingView): Promise<void> {

    if (busy) return;
    busy = true;

    try {
        const key = keyOf(view.session);
        show(await call('POST', `/sessions/${encodeURIComponent(view.session)}/evtaler/stop`, key ? { key } : {}),
             { kind: 'session', id: view.session });
    }
    finally {
        busy = false;
    }

}

/** The choice of a session in steps, under the payment by card. */
function evTalerChoice(view: ChargingView): TemplateResult | typeof nothing {

    const options = evTaler.optionsFor === view.session ? evTaler.options : null;

    if (!options || options.steps.length === 0 || options.exchanges.length === 0)
        return nothing;

    const t      = words.evTaler;
    const rates  = t.rates(options.rates.perKWh   ? money(Number(options.rates.perKWh),  options.currency, language) : null,
                           options.rates.perHour  ? money(Number(options.rates.perHour), options.currency, language) : null,
                           options.rates.flat     ? money(Number(options.rates.flat),    options.currency, language) : null);

    return html`
        <section class="card ev-taler">
            <h2>${t.payInSteps}</h2>
            ${rates ? html`<p class="rates">${rates}</p>` : nothing}
            <p class="muted">${t.how}</p>
            <form class="ev-taler-form" @submit=${(event: Event) => { event.preventDefault(); void startEVTaler(view); }}>
                <label>${t.step}
                    <select name="step" @change=${(event: Event) => { evTaler.step = (event.target as HTMLSelectElement).selectedIndex; }}>
                        ${options.steps.map((step, index) => html`<option ?selected=${index === evTaler.step}>${stepWords(step, words, language)}</option>`)}
                    </select>
                </label>
                ${options.exchanges.length > 1
                      ? html`<label>${t.exchange}
                                 <select name="exchange" @change=${(event: Event) => { evTaler.exchange = (event.target as HTMLSelectElement).selectedIndex; }}>
                                     ${options.exchanges.map((exchange, index) => html`<option ?selected=${index === evTaler.exchange}>${exchange.name ?? exchange.baseURL}</option>`)}
                                 </select>
                             </label>`
                      : html`<p class="muted">${t.exchange}: ${options.exchanges[0]!.name ?? options.exchanges[0]!.baseURL}</p>`}
                <label>${t.cap}
                    <input name="cap" type="text" inputmode="decimal" autocomplete="off" .value=${evTaler.cap}
                           @input=${(event: Event) => { evTaler.cap = (event.target as HTMLInputElement).value; }} />
                </label>
                <p class="muted">${t.capNote}</p>
                <button class="primary" type="submit" ?disabled=${busy}>${t.ask}</button>
            </form>
        </section>`;

}

/** A session in steps: what to pay now, how it charges, how it ended. */
function evTalerProgress(view: ChargingView): TemplateResult {

    const t        = words.evTaler;
    const session  = typeof view.evTaler === 'object' ? view.evTaler as EVTalerSession : null;
    const events   = evTaler.following === view.session ? evTaler.events : [];
    const status   = evTalerStatusOf(events);
    const key      = keyOf(view.session);
    const amount   = (text: string | undefined) => {
                         const parsed = talerAmountOf(text);
                         return parsed ? money(parsed.value, parsed.currency, language) : (text ?? '');
                     };

    const offer = (event: EVTalerEvent) => html`
        <div class="ev-taler-offer">
            <p class="headline">${t.offer(event.step ?? 0, amount(event.amount))}</p>
            ${event.covers?.from !== undefined && event.covers.to !== undefined
                  ? html`<p class="muted">${t.covers(event.covers.from, event.covers.to, event.covers.unit ?? session?.step.unit ?? '')}</p>`
                  : nothing}
            ${isTalerURI(event.talerPayURI)
                  ? html`<a class="button primary" href=${event.talerPayURI!} rel="noopener noreferrer">${t.payInWallet}</a>`
                  : nothing}
            ${event.payDeadline
                  ? html`<p class="muted">${t.payBy(clockTime(event.payDeadline, view.tariff.timeZone, language))}</p>`
                  : nothing}
        </div>`;

    const stopAndLink = status.phase === 'toPay' || status.phase === 'charging'
        ? key
              ? html`
                  <button class="primary stop" type="button" ?disabled=${busy} @click=${() => void stopEVTaler(view)}>${words.stop}</button>
                  <p class="muted keep-link">${words.keepThisLink}<br />
                      <a href=${returnLink(location.origin, view.session, key)} rel="noopener noreferrer">${words.stop}</a>
                  </p>`
              : html`<p class="muted">${words.noStopHere}</p>`
        : nothing;

    switch (status.phase) {

        case 'toPay':
            return html`
                <section class="card progress ev-taler">
                    ${offer(status.toPay!)}
                    <p class="muted" aria-busy="true">${t.waiting}</p>
                    ${stopAndLink}
                </section>`;

        case 'charging':
            return html`
                <section class="card progress charging ev-taler">
                    <p class="headline">${status.paidSteps > 0 ? t.charging(status.paidSteps) : words.starting}</p>
                    ${status.paid ? html`<p>${t.paidSoFar(money(status.paid.value, status.paid.currency, language))}</p>` : nothing}
                    ${status.toPay && status.paidSteps > 0
                          ? html`<p class="muted">${t.nextStep}</p>${offer(status.toPay)}`
                          : nothing}
                    ${stopAndLink}
                </section>`;

        case 'stopped':
            return html`
                <section class="card progress ended ev-taler">
                    <p class="headline">${status.refused ? t.refused : (t.stopped[status.stopReason ?? ''] ?? words.ended)}</p>
                    ${status.paid ? html`<p>${t.paidSoFar(money(status.paid.value, status.paid.currency, language))}</p>` : nothing}
                    <p class="muted" aria-busy="true">${words.stopping}</p>
                </section>`;

        case 'settled': {

            const settlement  = status.settlement!;
            const statement   = settlement.statement;
            const currency    = statement?.currency ?? status.paid?.currency ?? view.tariff.currency;
            const refunds     = settlement.refunds ?? [];

            return html`
                <section class="card progress ended ev-taler">
                    <p class="headline">${status.refused ? t.refused : (t.stopped[status.stopReason ?? ''] ?? words.ended)}</p>
                    <h2>${t.settlement}</h2>
                    ${statement
                          ? html`
                              <dl class="figures">
                                  ${statement.energy !== undefined
                                        ? html`<dt>${words.energy}</dt><dd>${Number(statement.energy).toLocaleString(language === 'de' ? 'de-DE' : 'en-GB', { maximumFractionDigits: 3 })} kWh</dd>`
                                        : nothing}
                                  <dt>${t.price}</dt>
                                  <dd>${money(Number(statement.price ?? 0), currency, language)}</dd>
                                  <dt>${t.paid}</dt>
                                  <dd>${money(Number(statement.paid ?? 0), currency, language)}</dd>
                                  <dt>${t.refunded}</dt>
                                  <dd>${money(Number(statement.refunded ?? 0), currency, language)}</dd>
                              </dl>`
                          : html`<p class="muted">${t.noStatement}</p>`}
                    ${refunds.length > 0
                          ? html`
                              <ul class="ev-taler-refunds">
                                  ${refunds.map(refund => html`
                                      <li>${t.refunded}: ${amount(refund.amount)}
                                          ${isTalerURI(refund.talerRefundURI)
                                                ? html`<br /><a href=${refund.talerRefundURI!} rel="noopener noreferrer">${t.collectRefund}</a>`
                                                : nothing}
                                      </li>`)}
                              </ul>`
                          : nothing}
                </section>`;

        }

    }

}

// ---------------------------------------------------------------------------
// What is drawn
// ---------------------------------------------------------------------------

function frame(content: TemplateResult, kind: string = ''): TemplateResult {
    return html`
        <main class="pay ${kind}">
            ${content}
            <footer class="pay-footer">${config.serverVersion}</footer>
        </main>`;
}

function nothingToAsk(): TemplateResult {
    return frame(html`
        <section class="card refusal">
            <h1>${words.title}</h1>
            <p>${words.noCode}</p>
        </section>`, 'refused');
}

function asking(): TemplateResult {
    return frame(html`
        <section class="card asking" aria-busy="true">
            <p>${words.asking}</p>
        </section>`);
}

function refusal(answer: Refusal): TemplateResult {

    const said = words.refusals[answer.reason];

    return frame(html`
        <section class="card refusal reason-${answer.reason}" role="alert">
            <h1>${said.headline}</h1>
            <p>${said.text}</p>
            ${answer.reason === 'tooMany' && answer.retryAfterSeconds
                  ? html`<p class="muted">${words.tryAgainIn(answer.retryAfterSeconds)}</p>`
                  : nothing}
        </section>`, 'refused');

}

function chargingView(view: ChargingView): TemplateResult {

    const tariff    = view.tariff;
    const location_ = view.station.location;
    const altText   = altTextOf(tariff, language);

    return frame(html`

        ${progress(view)}

        <section class="card station">
            <p class="label">${words.chargingPoint}</p>
            <h1 class="evse-id">${view.evse.evseId ?? view.evse.id}</h1>
            ${view.state === 'checked'
                  ? html`<p class="status status-${view.evse.status.toLowerCase()}">${words.status[view.evse.status] ?? view.evse.status}</p>`
                  : nothing}
            ${location_
                  ? html`<address>
                             ${location_.name ? html`<strong>${location_.name}</strong><br />` : nothing}
                             ${location_.address}<br />
                             ${location_.postalCode ?? ''} ${location_.city}
                         </address>`
                  : nothing}
            ${view.station.operator
                  ? html`<p class="muted">${words.operator}: ${view.station.operator}</p>`
                  : nothing}
        </section>

        ${view.state === 'ended' && view.receipt ? receipt(view) : nothing}

        <section class="card tariff">
            <h2>${words.priceNow}</h2>
            <ul class="prices">
                ${tariff.now.map(price => priceItem(price, view))}
            </ul>
            ${tariff.minPrice ? html`<p class="muted">${words.minPrice(money(tariff.minPrice.inclVat ?? tariff.minPrice.exclVat, tariff.currency, language))}</p>` : nothing}
            ${tariff.maxPrice ? html`<p class="muted">${words.maxPrice(money(tariff.maxPrice.inclVat ?? tariff.maxPrice.exclVat, tariff.currency, language))}</p>` : nothing}
            ${view.state === 'checked' && tariff.nextChange
                  ? html`<p class="next-change">${words.nextChange(clockTime(tariff.nextChange, tariff.timeZone, language))}</p>`
                  : nothing}
            ${altText ? html`<p class="alt-text">${altText}</p>` : nothing}
            ${tariff.elements.length > 1 ? allPrices(view) : nothing}
            ${tariff.altURL && /^https:\/\//i.test(tariff.altURL)
                  ? html`<p><a href=${tariff.altURL} rel="noopener noreferrer" target="_blank">${words.moreAboutPrices}</a></p>`
                  : nothing}
        </section>

        ${view.state === 'checked' ? payment(view) : nothing}
        ${view.state === 'checked' && view.evTaler === true ? evTalerChoice(view) : nothing}`);

}

/** Where a paid charge stands, at the top of the page. */
function progress(view: ChargingView): TemplateResult | typeof nothing {

    const currency = view.payment.currency ?? view.tariff.currency;

    switch (view.state) {

        case 'paying':
        case 'starting':
        case 'stopping':
            return html`
                <section class="card progress" aria-busy="true">
                    <p class="headline">${words[view.state]}</p>
                </section>`;

        case 'charging': {
            const key = keyOf(view.session);
            return html`
                <section class="card progress charging">
                    <p class="headline">${words.charging}</p>
                    ${view.charging
                          ? html`
                              <dl class="figures">
                                  <dt>${words.energy}</dt>
                                  <dd>${view.charging.energyKWh.toLocaleString(language === 'de' ? 'de-DE' : 'en-GB', { maximumFractionDigits: 3 })} kWh</dd>
                                  <dt>${words.costSoFar}</dt>
                                  <dd>${money(view.charging.costSoFar, currency, language)}</dd>
                              </dl>
                              ${view.charging.started
                                    ? html`<p class="muted">${words.since(clockTime(view.charging.started, view.tariff.timeZone, language))}</p>`
                                    : nothing}`
                          : nothing}
                    ${key
                          ? html`
                              ${view.charging?.canStop
                                    ? html`<button class="primary stop" type="button" ?disabled=${busy} @click=${() => void stop(view)}>${words.stop}</button>`
                                    : nothing}
                              <p class="muted keep-link">${words.keepThisLink}<br />
                                  <a href=${returnLink(location.origin, view.session, key)} rel="noopener noreferrer">${words.stop}</a>
                              </p>`
                          : html`<p class="muted">${words.noStopHere}</p>`}
                </section>`;
        }

        case 'failed':
            return html`
                <section class="card refusal" role="alert">
                    <p class="headline">${view.failure ? words.failures[view.failure] : words.refusals.notNow.headline}</p>
                    <p>${words.refusals.expired.text}</p>
                </section>`;

        case 'ended':
            return html`
                <section class="card progress ended">
                    <p class="headline">${words.ended}</p>
                </section>`;

        case 'evTaler':
            return evTalerProgress(view);

        default:
            return nothing;

    }

}

function payment(view: ChargingView): TemplateResult {

    if (!view.payment.available || view.payment.hold === undefined)
        return html`
            <section class="card payment">
                <p>${words.paymentSoon}</p>
                <p class="muted">${words.validUntil(clockTime(view.validUntil, view.tariff.timeZone, language))}</p>
            </section>`;

    const hold = money(view.payment.hold, view.payment.currency ?? view.tariff.currency, language);

    return html`
        <section class="card payment">
            <button class="primary" type="button" ?disabled=${busy} @click=${() => void pay(view)}>${words.payAndCharge(hold)}</button>
            <p class="muted">${words.holdNote(hold, Math.round((view.payment.timeoutSeconds ?? 300) / 60))}</p>
            <p class="muted">${words.validUntil(clockTime(view.validUntil, view.tariff.timeZone, language))}</p>
        </section>`;

}

function receipt(view: ChargingView): TemplateResult {

    const r           = view.receipt!;
    const currency    = r.currency ?? view.tariff.currency;
    const released    = r.held !== null && r.captured !== null ? r.held - r.captured : null;
    const settlement  = r.settlement ?? null;
    const issuer      = r.issuer ?? null;

    return html`
        <section class="card receipt">
            <h2>${words.receipt}</h2>
            ${issuer
                  ? html`<address class="issuer">
                             <strong>${issuer.name}</strong><br />
                             ${issuer.address.split(/\r?\n/).map((line, i) => i === 0 ? html`${line}` : html`<br />${line}`)}
                             ${issuer.vatId ? html`<br />${words.vatId} ${issuer.vatId}` : nothing}
                         </address>`
                  : nothing}
            <dl class="figures">
                ${r.number ? html`<dt>${words.receiptNumber}</dt><dd>${r.number}</dd>` : nothing}
                ${r.ended  ? html`<dt>${words.date}</dt><dd>${dateOf(r.ended, view.tariff.timeZone)}</dd>` : nothing}
                <dt>${words.energy}</dt>
                <dd>${r.energyKWh.toLocaleString(language === 'de' ? 'de-DE' : 'en-GB', { maximumFractionDigits: 3 })} kWh</dd>
                ${r.durationMinutes !== null ? html`<dt>${words.durationLabel}</dt><dd>${words.duration(r.durationMinutes)}</dd>` : nothing}
            </dl>
            ${settlement ? settlementOf(settlement, currency) : nothing}
            <dl class="figures">
                ${!settlement && r.cost !== null ? html`<dt>${words.cost}</dt><dd>${money(r.cost, currency, language)}</dd>` : nothing}
                ${r.held     !== null ? html`<dt>${words.held}</dt><dd>${money(r.held, currency, language)}</dd>` : nothing}
                ${r.captured !== null ? html`<dt>${words.charged}</dt><dd>${money(r.captured, currency, language)}</dd>` : nothing}
                ${released   !== null ? html`<dt>${words.released}</dt><dd>${money(released, currency, language)}</dd>` : nothing}
            </dl>
            ${r.limitReached ? html`<p class="muted">${words.limitReached}</p>` : nothing}
            ${r.captureState ? html`<p class="muted">${words.captureStates[r.captureState]}</p>` : nothing}
            ${r.started ? html`<p class="muted">${clockTime(r.started, view.tariff.timeZone, language)} – ${r.ended ? clockTime(r.ended, view.tariff.timeZone, language) : ''}</p>` : nothing}
            ${!issuer ? html`<p class="muted">${words.notAnInvoice}</p>` : nothing}
        </section>
        ${transparencyOf(view)}`;

}

/**
 * What the meter signed, and the files to check it with: OCMF, which most
 * transparency software reads, and the transparency record of Chargy, which
 * says who sold the charge, where, and at which tariff as well.
 */
function transparencyOf(view: ChargingView): TemplateResult {

    const t = view.receipt?.transparency ?? null;

    if (!t)
        return html`
            <section class="card transparency">
                <h2>${words.transparency}</h2>
                <p class="muted">${words.notSigned}</p>
            </section>`;

    const verdict = verdictOf(t.verification);

    return html`
        <section class="card transparency">
            <h2>${words.transparency}</h2>
            <p class="verdict ${verdict}">${words.verdicts[verdict](t.verification)}</p>
            ${t.publicKey
                  ? html`<p class="muted">${words.meterKey}:<br /><code class="meter-key">${t.publicKey}</code></p>`
                  : nothing}
            <ul class="files">
                ${t.files.map(file => html`
                      <li><a href=${receiptFileURL(config.apiBase, view.session, file)} download rel="noreferrer">${words.files[file]}</a></li>`)}
            </ul>
            <p class="muted">${words.checkYourself}</p>
        </section>`;

}

function settlementOf(settlement: Settlement, currency: string): TemplateResult {
    return html`
        <ul class="prices lines">
            ${settlement.lines.map(line => {
                  const words_ = receiptLine(line, currency, words, language);
                  return html`
                      <li>
                          <span class="dimension">${words_.label}</span>
                          <span class="amount">${words_.amount}</span>
                          ${words_.quantity ? html`<span class="note">${words_.quantity}</span>` : nothing}
                      </li>`;
              })}
        </ul>
        ${(settlement.billingErrors ?? []).length > 0
              ? html`<p class="note billing-error">${words.billingError}</p>`
              : nothing}
        <dl class="figures">
            ${settlement.taxIncluded !== 'na' ? html`<dt>${words.net}</dt><dd>${money(settlement.net, currency, language)}</dd>` : nothing}
            ${settlement.vatByRate.map(rate => html`<dt>${words.vatAt(rateOf(rate.rate, language))}</dt><dd>${money(rate.vat, currency, language)}</dd>`)}
            <dt><strong>${words.total}</strong></dt>
            <dd><strong>${money(settlement.gross, currency, language)}</strong></dd>
        </dl>`;
}

/** The day of a moment, as the clock at the charging point has it. */
function dateOf(iso: string, timeZone: string): string {
    const moment = new Date(iso);
    try {
        return new Intl.DateTimeFormat(language === 'de' ? 'de-DE' : 'en-GB', { dateStyle: 'medium', timeZone }).format(moment);
    }
    catch {
        return new Intl.DateTimeFormat(language === 'de' ? 'de-DE' : 'en-GB', { dateStyle: 'medium' }).format(moment);
    }
}

function priceItem(price: Price, view: ChargingView): TemplateResult {

    const line = priceLine(price, view.tariff, words, language);

    return html`
        <li>
            <span class="dimension">${words.dimension[price.dimension] ?? price.dimension}</span>
            <span class="amount">${line.amount}</span>
            <span class="unit">${line.unit}</span>
            ${line.note ? html`<span class="note">${line.note}</span>` : nothing}
        </li>`;

}

function allPrices(view: ChargingView): TemplateResult {
    return html`
        <details class="elements">
            <summary>${words.allPrices}</summary>
            <ol>
                ${view.tariff.elements.map(element => html`
                    <li class=${element.appliesNow ? 'now' : ''}>
                        <p class="conditions">
                            ${conditionsOf(element.restrictions, words) || '—'}
                            ${element.appliesNow ? html`<span class="badge">${words.appliesNow}</span>` : nothing}
                        </p>
                        <ul class="prices">${element.prices.map(price => priceItem(price, view))}</ul>
                    </li>`)}
            </ol>
        </details>`;
}

// ---------------------------------------------------------------------------
// The payment provider of the test bench
// ---------------------------------------------------------------------------

/**
 * The page of the fake payment provider: what a real provider's page would
 * be, with the outcome chosen by hand. Its server offers it only where the
 * CSMS is configured with that provider.
 */
async function fakePSP(payment: string): Promise<void> {

    const json = await callJSON('GET', `/psp/fake/${encodeURIComponent(payment)}`) as
                     { ok?: boolean; session?: string; amount?: number; currency?: string; state?: string } | null;

    if (!json?.ok || !json.session || json.amount === undefined || !json.currency) {
        draw(refusal({ ok: false, reason: 'gone' }));
        return;
    }

    const session  = json.session;
    const back     = (): void => location.assign(`/s/${encodeURIComponent(session)}`);

    const decide   = async (decision: 'accept' | 'decline'): Promise<void> => {
        await callJSON('POST', `/psp/fake/${encodeURIComponent(payment)}`, { decision });
        back();
    };

    draw(frame(html`
        <section class="card fake-psp">
            <p class="label">${words.fakePSP}</p>
            <h1>${money(json.amount, json.currency, language)}</h1>
            <p>${words.fakeAmount(money(json.amount, json.currency, language))}</p>
            <div class="buttons">
                <button class="primary"   type="button" @click=${() => void decide('accept')}>${words.fakeAccept}</button>
                <button class="secondary" type="button" @click=${() => void decide('decline')}>${words.fakeDecline}</button>
                <button class="secondary" type="button" @click=${back}>${words.fakeNoAnswer}</button>
            </div>
        </section>`));

}
