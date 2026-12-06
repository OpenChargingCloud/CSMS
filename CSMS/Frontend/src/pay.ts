// What the page decides, as opposed to what it draws - see pay-rules.test.ts.
import { addressAfter,
         altTextOf,
         answerOf,
         clockTime,
         conditionsOf,
         languageOf,
         priceLine,
         routeOf,
         money,
         vocabularyOf,
         type Answer,
         type ChargingView,
         type Language,
         type Price,
         type Refusal,
         type Route,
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
 * sign-in, no router, nothing that talks to /api/v1. It asks the CSMS one
 * question - is the code good, and what does a charge here cost - and then
 * keeps asking about the session that answer opened, so that a page left open
 * does not go on showing a free charging point somebody else has since taken.
 *
 * The code leaves the address bar as soon as it has been answered: a page
 * bookmarked, shared or put back on the screen tomorrow carries the session,
 * which runs out, and not the code.
 */

/** How often a page that shows a charging point asks again. */
const refreshEvery_ms = 15_000;

const language: Language  = languageOf(globalThis.navigator?.languages ?? [ globalThis.navigator?.language ?? 'en' ]);
const words: Vocabulary   = vocabularyOf(language);
const root                = must<HTMLElement>(document, '#pay');

let timer: number | undefined;

document.documentElement.lang  = language;
document.title                 = words.title;

void start();

async function start(): Promise<void> {

    const route = routeOf(location.pathname, location.search);

    if (route.kind === 'nothing') {
        draw(nothingToAsk());
        return;
    }

    draw(asking());

    await ask(route);

}

/** One question to the CSMS, and the page drawn from its answer. */
async function ask(route: Exclude<Route, { kind: 'nothing' }>): Promise<void> {

    const answer = await question(route);

    const address = addressAfter(route, answer);
    if (address !== null && address !== location.pathname + location.search)
        history.replaceState(null, '', address);

    if (answer.ok) {
        draw(chargingView(answer));
        later(() => ask({ kind: 'session', id: answer.session }));
    }
    else {
        draw(refusal(answer));
        // Waiting out a limit is something the page can do by itself; every
        // other refusal needs somebody to scan again.
        if (answer.reason === 'tooMany' && route.kind === 'session')
            later(() => ask(route), (answer.retryAfterSeconds ?? 60) * 1000);
    }

}

async function question(route: Exclude<Route, { kind: 'nothing' }>): Promise<Answer> {

    const init: RequestInit = {
        cache:           'no-store',
        credentials:     'omit',
        referrerPolicy:  'no-referrer',
        headers:         { 'Accept': 'application/json' }
    };

    try {

        const response = route.kind === 'check'
                             ? await fetch(`${config.apiBase}/check`, {
                                   ...init,
                                   method:   'POST',
                                   headers:  { ...init.headers, 'Content-Type': 'application/json' },
                                   body:     JSON.stringify({ payId: route.payId, evseId: route.evseId, totp: route.totp })
                               })
                             : await fetch(`${config.apiBase}/sessions/${encodeURIComponent(route.id)}`, init);

        if (!response.ok && response.status !== 429)
            return { ok: false, reason: 'unreachable' };

        return answerOf(await response.json());

    }
    catch {
        return { ok: false, reason: 'unreachable' };
    }

}

function later(what: () => Promise<void>, after_ms: number = refreshEvery_ms): void {
    if (timer !== undefined)
        clearTimeout(timer);
    timer = window.setTimeout(() => { timer = undefined; void what(); }, after_ms);
}

function draw(template: TemplateResult): void {
    render(root, template);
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
    const location  = view.station.location;
    const altText   = altTextOf(tariff, language);

    return frame(html`

        <section class="card station">
            <p class="label">${words.chargingPoint}</p>
            <h1 class="evse-id">${view.evse.evseId ?? view.evse.id}</h1>
            <p class="status status-${view.evse.status.toLowerCase()}">${words.status[view.evse.status] ?? view.evse.status}</p>
            ${location
                  ? html`<address>
                             ${location.name ? html`<strong>${location.name}</strong><br />` : nothing}
                             ${location.address}<br />
                             ${location.postalCode ?? ''} ${location.city}
                         </address>`
                  : nothing}
            ${view.station.operator
                  ? html`<p class="muted">${words.operator}: ${view.station.operator}</p>`
                  : nothing}
        </section>

        <section class="card tariff">
            <h2>${words.priceNow}</h2>
            <ul class="prices">
                ${tariff.now.map(price => priceItem(price, view))}
            </ul>
            ${tariff.minPrice ? html`<p class="muted">${words.minPrice(money(tariff.minPrice.inclVat ?? tariff.minPrice.exclVat, tariff.currency, language))}</p>` : nothing}
            ${tariff.maxPrice ? html`<p class="muted">${words.maxPrice(money(tariff.maxPrice.inclVat ?? tariff.maxPrice.exclVat, tariff.currency, language))}</p>` : nothing}
            ${tariff.nextChange
                  ? html`<p class="next-change">${words.nextChange(clockTime(tariff.nextChange, tariff.timeZone, language))}</p>`
                  : nothing}
            ${altText ? html`<p class="alt-text">${altText}</p>` : nothing}
            ${tariff.elements.length > 1 ? allPrices(view) : nothing}
            ${tariff.altURL && /^https:\/\//i.test(tariff.altURL)
                  ? html`<p><a href=${tariff.altURL} rel="noopener noreferrer" target="_blank">${words.moreAboutPrices}</a></p>`
                  : nothing}
        </section>

        <section class="card payment">
            <p>${words.paymentSoon}</p>
            <p class="muted">${words.validUntil(clockTime(view.validUntil, tariff.timeZone, language))}</p>
        </section>`);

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
